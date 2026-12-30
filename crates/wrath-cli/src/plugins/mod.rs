//! `wrath plugins`: test, install, list and remove plugins. Offline: it needs no hub.
//!
//! A plugin is one `index.js` that exports `spec` and `run(ctx)` (see docs/plugins.md), or
//! the older pair `plugin.toml` and `codec.js` with `tests/replies.toml`. Every command reads a
//! plugin through the hub's own loader, so `test` and `install` accept exactly what the hub
//! loads and refuse what it refuses, with the same sentence.
//!
//! - `wrath plugins test [DIR]` compiles `index.js` and prints what its spec grants. With
//!   `tests/fixture.json` (or `--fixture PATH`) it also runs `run(ctx)` offline against the
//!   fixture's frames and replies and checks its expected devices and facts. For the
//!   older format it derives the manifest, lints the codec against its `[profiles]`, and
//!   replays `tests/replies.toml` with a test clock and a fixed seed.
//! - `wrath plugins install DIR` checks the plugin the same way, shows what it may reach that
//!   the installed copy may not (asking for `--yes`), and puts it in place in one step.
//! - `wrath plugins list` and `wrath plugins remove ID` read and change the hub's plugins folder.
//! - `wrath plugins new ID --kind KIND` writes a working `index.js` and fixture to start from,
//!   and `wrath plugins spec` prints the authoring contract (Markdown, or JSON with `--json`).

mod scaffold;
pub use scaffold::PluginKind;

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{json, Value};
use wrath_daemon::plugins::host::fixture::{
    run_script_fixture, FixtureReport, ScriptFixture, FIXTURE_FILE, MAX_FIXTURE_BYTES,
};
use wrath_daemon::plugins::host::manifest::{Derived, FieldKind, StreamKind, TcpFraming, Transport};
use wrath_daemon::plugins::host::package::{
    load_integration, plain_dir, read_optional_plain_file, LoadedIntegration, CODEC_FILE,
    MANIFEST_FILE, MAX_REPLIES_BYTES, REPLIES_FILE, SCRIPT_FILE,
};
use wrath_daemon::plugins::host::replies::{lint, replay, Replies};
use wrath_daemon::plugins::host::traits::StandardProfile;
use wrath_daemon::plugins::host::ScriptPackage;
use wrath_daemon::plugins::{PLUGINS_DIR, SETTINGS_DIR};

use wrath_core::{EgressRule, SandboxCapability};

use crate::problem::{Exit, Problem};

/// Arguments for `wrath plugins`.
#[derive(Debug, Args)]
pub struct PluginsArgs {
    #[command(subcommand)]
    pub command: PluginsCommand,
}

/// `wrath plugins` subcommands.
#[derive(Debug, Subcommand)]
pub enum PluginsCommand {
    /// Check a plugin: what it may reach, its codec against its profiles, its recorded replies
    Test {
        /// The plugin's folder [default: this folder]
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Run an index.js against this fixture [default: DIR/tests/fixture.json when present]
        #[arg(long, value_name = "PATH")]
        fixture: Option<PathBuf>,
    },
    /// Check a plugin and put it in the hub's plugins folder
    Install {
        /// The plugin's folder
        #[arg(value_name = "DIR")]
        dir: PathBuf,
        /// The hub's data folder [default: the one in the hub's wrath.toml]
        #[arg(long, value_name = "PATH")]
        data_dir: Option<PathBuf>,
        /// Install even when it may reach more than the copy installed now
        #[arg(long)]
        yes: bool,
    },
    /// List the plugins in the hub's plugins folder
    List {
        /// The hub's data folder [default: the one in the hub's wrath.toml]
        #[arg(long, value_name = "PATH")]
        data_dir: Option<PathBuf>,
    },
    /// Start a new index.js plugin, with a fixture that wrath plugins test runs
    New {
        /// The plugin's id: lowercase letters, digits and dashes
        #[arg(value_name = "ID")]
        id: String,
        /// The transport it uses
        #[arg(long, value_enum)]
        kind: PluginKind,
        /// The folder to create <ID> in [default: this folder]
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
    },
    /// Print the plugin authoring guide: every trait, field, transport and limit
    Spec,
    /// Take a plugin out of the hub's plugins folder
    Remove {
        /// The plugin's id
        id: String,
        /// The hub's data folder [default: the one in the hub's wrath.toml]
        #[arg(long, value_name = "PATH")]
        data_dir: Option<PathBuf>,
    },
}

fn io_problem(err: std::io::Error) -> Problem {
    Problem::failed(
        "output_failed",
        format!("Couldn't write the output: {err}."),
    )
}

/// Writes `text` line by line, each line made safe for a terminal (a plugin's own words are
/// shown here).
fn write_lines<W: Write>(out: &mut W, text: &str) -> Result<(), Problem> {
    for line in text.lines() {
        writeln!(out, "{}", crate::format::sanitize_terminal(line)).map_err(io_problem)?;
    }
    Ok(())
}

fn sentence(text: &str) -> String {
    let text = text.trim();
    // A sentence that starts with a file's name keeps the name as it is spelled.
    let first = text.split_whitespace().next().unwrap_or_default();
    let mut out = if first.contains('.') || first.contains('/') {
        text.to_string()
    } else {
        crate::home::text::capitalize(text)
    };
    if !out.ends_with(['.', '?', '!']) {
        out.push('.');
    }
    out
}

/// The hub's data folder: `--data-dir`, or the one the hub's configuration names.
fn data_dir(flag: Option<&Path>, config: Option<&Path>) -> Result<PathBuf, Problem> {
    if let Some(dir) = flag {
        return Ok(dir.to_path_buf());
    }
    use wrath_daemon::locate::{locate_from_env, Located};
    match locate_from_env(config) {
        Ok(Located::Found(path, _)) => wrath_daemon::DaemonConfig::load(&path)
            .map(|config| config.daemon.data_dir)
            .map_err(|err| Problem::usage("config_problem", format!("The hub's configuration at {} does not load: {err}", path.display()))),
        Ok(Located::Missing { .. }) => Err(Problem::usage(
            "no_data_dir",
            "No hub configuration was found on this machine. Give the hub's data folder with --data-dir.",
        )),
        Err(message) => Err(Problem::usage("config_problem", sentence(&message))),
    }
}

/// Whether the hub's own configuration file, for this same data folder, has a section for
/// `id` (a hand-written `[integrations.<id>]`). Settings saved through the hub are checked
/// in `remove` from the data folder itself.
fn configured_in(config: Option<&Path>, data: &Path, id: &str) -> bool {
    use wrath_daemon::locate::{locate_from_env, Located};
    let Ok(Located::Found(path, _)) = locate_from_env(config) else {
        return false;
    };
    wrath_daemon::DaemonConfig::load(&path).is_ok_and(|config| {
        config.daemon.data_dir == data && wrath_daemon::managed::has_section(&config, id)
    })
}

fn still_added(id: &str) -> Problem {
    Problem::new(
        Exit::Failed,
        "still_added",
        format!("{id} is still added on the hub. Remove it first with: wrath integrations remove {id}. That also forgets its devices and secrets."),
    )
}

/// The line that names an MQTT subscription, so an install or update shows it.
fn mqtt_line(derived: &Derived) -> Option<String> {
    derived
        .mqtt_topic_field
        .as_ref()
        .map(|field| format!("MQTT subscribe (read-only, field '{field}')"))
}

/// One line per capability, in the wire shape the hub enforces.
fn capability_lines(derived: &Derived) -> Vec<String> {
    let mut lines: Vec<String> = derived
        .capabilities
        .iter()
        .map(|c| serde_json::to_string(c).unwrap_or_default())
        .collect();
    lines.extend(mqtt_line(derived));
    lines
}

fn transport_words(derived: &Derived) -> String {
    if let Some(field) = &derived.mqtt_topic_field {
        return format!(
            "MQTT messages on the one exact topic in its {field} setting, through the hub's own broker (receive only)"
        );
    }
    if let Some(tcp) = &derived.tcp {
        let framing = match tcp.framing {
            TcpFraming::Newline => "newline",
            TcpFraming::LengthU32Be => "length-prefixed",
        };
        return format!(
            "TCP port {} on your own network ({framing} framing)",
            tcp.port
        );
    }
    match &derived.transport {
        Transport::Udp { port } => format!("UDP port {port} on your own network"),
        Transport::LanHttp { port } => format!("HTTP port {port} on your own network"),
        Transport::CloudHttp { host, .. } => format!("HTTPS to {host}"),
    }
}

/// Runs `wrath plugins`.
pub fn run<W: Write, E: Write>(
    args: &PluginsArgs,
    config: Option<&Path>,
    json: bool,
    out: &mut W,
    err: &mut E,
) -> Result<(), Problem> {
    let _ = err;
    match &args.command {
        PluginsCommand::Test { dir, fixture } => test(
            dir.as_deref().unwrap_or(Path::new(".")),
            fixture.as_deref(),
            json,
            out,
        ),
        PluginsCommand::Install {
            dir,
            data_dir: flag,
            yes,
        } => {
            let data = data_dir(flag.as_deref(), config)?;
            install(dir, &data, *yes, json, out)
        }
        PluginsCommand::New { id, kind, out: dir } => {
            scaffold::new(id, *kind, dir.as_deref(), json, out)
        }
        PluginsCommand::Spec => {
            let contract = wrath_daemon::plugins::host::contract::contract();
            if json {
                crate::format::write_json(out, &contract).map_err(io_problem)
            } else {
                let text = wrath_daemon::plugins::host::contract::render_markdown(&contract);
                out.write_all(text.as_bytes()).map_err(io_problem)
            }
        }
        PluginsCommand::List { data_dir: flag } => {
            let data = data_dir(flag.as_deref(), config)?;
            list(&data, json, out)
        }
        PluginsCommand::Remove { id, data_dir: flag } => {
            let data = data_dir(flag.as_deref(), config)?;
            if configured_in(config, &data, id) {
                return Err(still_added(id));
            }
            remove(id, &data, json, out)
        }
    }
}

fn load(dir: &Path) -> Result<LoadedIntegration, Problem> {
    let loaded = load_integration(dir, None)
        .map_err(|e| Problem::failed("plugin_refused", sentence(&e.to_string())))?;
    let derived = derived_of(&loaded);
    let problem = match &loaded {
        LoadedIntegration::Script(_) => wrath_daemon::plugins::script_id_problem(&derived.id),
        LoadedIntegration::Legacy(_) => None,
    };
    if let Some(problem) = problem.or_else(|| wrath_daemon::plugins::id_problem(&derived.id, false))
    {
        return Err(Problem::failed("plugin_refused", sentence(&problem)));
    }
    Ok(loaded)
}

fn derived_of(loaded: &LoadedIntegration) -> &Derived {
    match loaded {
        LoadedIntegration::Script(script) => script.derived(),
        LoadedIntegration::Legacy(plugin) => &plugin.derived,
    }
}

fn profile_lines(derived: &Derived) -> String {
    let mut text = String::new();
    for (name, profile) in &derived.profiles {
        let traits: Vec<String> = profile
            .traits
            .iter()
            .map(|t| t.as_str().to_string())
            .collect();
        let takes: Vec<String> = profile
            .accepts()
            .iter()
            .map(|s| s.as_str().to_string())
            .collect();
        text.push_str(&format!(
            "Profile {name}: {} (takes {}).\n",
            traits.join(", "),
            if takes.is_empty() {
                "nothing".to_string()
            } else {
                takes.join(", ")
            }
        ));
    }
    let secrets: Vec<&str> = derived
        .fields
        .iter()
        .filter(|f| f.kind == FieldKind::Secret)
        .map(|f| f.key.as_str())
        .collect();
    if !secrets.is_empty() {
        text.push_str(&format!(
            "Secrets, sealed in the hub's vault: {}.\n",
            secrets.join(", ")
        ));
    }
    text
}

/// The fixture to run: `--fixture`, or `tests/fixture.json` in the plugin's folder.
fn read_fixture(
    dir: &Path,
    flag: Option<&Path>,
) -> Result<Option<(String, ScriptFixture)>, Problem> {
    let refused = |name: &str, e: String| {
        Problem::failed("fixture_refused", sentence(&format!("{name}: {e}")))
    };
    let (name, text) = match flag {
        Some(path) => {
            let name = path.display().to_string();
            let size = std::fs::metadata(path).map_err(|e| {
                Problem::usage("fixture_missing", sentence(&format!("{name}: {e}")))
            })?;
            if size.len() > MAX_FIXTURE_BYTES as u64 {
                return Err(refused(
                    &name,
                    format!("larger than {MAX_FIXTURE_BYTES} bytes"),
                ));
            }
            let text = std::fs::read_to_string(path).map_err(|e| refused(&name, e.to_string()))?;
            (name, text)
        }
        None => match read_optional_plain_file(dir, FIXTURE_FILE, MAX_FIXTURE_BYTES as u64)
            .map_err(|e| refused(FIXTURE_FILE, e.to_string()))?
        {
            Some(text) => (FIXTURE_FILE.to_string(), text),
            None => return Ok(None),
        },
    };
    let fixture = ScriptFixture::parse(&text).map_err(|e| refused(&name, e))?;
    Ok(Some((name, fixture)))
}

/// Runs the fixture on a runtime of its own, so a stuck plugin cannot outlive its deadline.
fn execute(script: &ScriptPackage, fixture: ScriptFixture) -> Result<FixtureReport, Problem> {
    let script = script.clone();
    let failed = |e: String| Problem::failed("fixture_failed", sentence(&e));
    std::thread::Builder::new()
        .name("plugin-fixture".into())
        .spawn(move || -> Result<FixtureReport, String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            Ok(runtime.block_on(run_script_fixture(&script, &fixture)))
        })
        .map_err(|e| failed(e.to_string()))?
        .join()
        .map_err(|_| failed("the fixture run stopped unexpectedly".into()))?
        .map_err(failed)
}

/// `wrath plugins test` for a single-file plugin: it compiled, so say what it may reach, then
/// run its fixture when it has one.
fn test_script<W: Write>(
    script: &ScriptPackage,
    dir: &Path,
    fixture: Option<&Path>,
    json: bool,
    out: &mut W,
) -> Result<(), Problem> {
    let derived = script.derived();
    let run = match read_fixture(dir, fixture)? {
        Some((name, fixture)) => Some((name, execute(script, fixture)?)),
        None => None,
    };
    if let Some((name, report)) = &run {
        write_run(script, name, report, json, out)?;
        if !report.passed {
            let first = report.failures.first().map_or("", String::as_str);
            return Err(Problem::failed(
                "fixture_failed",
                sentence(&format!(
                    "{name} did not pass: {} failure(s). The first: {first}",
                    report.failures.len()
                )),
            ));
        }
        return Ok(());
    }
    if json {
        let document = json!({
            "id": derived.id,
            "name": derived.name,
            "format": SCRIPT_FILE,
            "connection": derived.connection(),
            "reaches": transport_words(derived),
            "mqtt_topic_field": derived.mqtt_topic_field,
            "compiled": true,
            "executed": false,
            "capabilities": derived.capabilities,
            "profiles": derived.profiles.iter().map(|(name, p)| (name.clone(), json!(p.traits.iter().map(|t| t.as_str().to_string()).collect::<Vec<_>>()))).collect::<serde_json::Map<String, Value>>(),
        });
        return crate::format::write_json(out, &document).map_err(io_problem);
    }
    let mut text = format!(
        "{} ({}): {}\nReaches {}.\nCapabilities, derived from {SCRIPT_FILE}:\n",
        derived.name,
        derived.id,
        derived.summary,
        transport_words(derived)
    );
    for line in capability_lines(derived) {
        text.push_str(&format!("  {line}\n"));
    }
    text.push_str(&profile_lines(derived));
    text.push_str(&format!(
        "{SCRIPT_FILE} compiled; no frames executed (run(ctx) was not started).\n"
    ));
    write_lines(out, &text)
}

/// The compile and execution results of a fixture run, kept apart.
fn write_run<W: Write>(
    script: &ScriptPackage,
    name: &str,
    report: &FixtureReport,
    json: bool,
    out: &mut W,
) -> Result<(), Problem> {
    let derived = script.derived();
    if json {
        let document = json!({
            "id": derived.id,
            "name": derived.name,
            "format": SCRIPT_FILE,
            "connection": derived.connection(),
            "reaches": transport_words(derived),
            "mqtt_topic_field": derived.mqtt_topic_field,
            "capabilities": derived.capabilities,
            "profiles": derived.profiles.iter().map(|(name, p)| (name.clone(), json!(p.traits.iter().map(|t| t.as_str().to_string()).collect::<Vec<_>>()))).collect::<serde_json::Map<String, Value>>(),
            "fixture": name,
            "compiled": report.compiled,
            "executed": report.executed,
            "passed": report.passed,
            "mounts": report.mounts,
            "facts": report.facts,
            "failures": report.failures,
            "run_error": report.error,
        });
        return crate::format::write_json(out, &document).map_err(io_problem);
    }
    let mut text = format!(
        "{} ({}): {}\nReaches {}.\nCapabilities, derived from {SCRIPT_FILE}:\n",
        derived.name,
        derived.id,
        derived.summary,
        transport_words(derived)
    );
    for line in capability_lines(derived) {
        text.push_str(&format!("  {line}\n"));
    }
    text.push_str(&profile_lines(derived));
    text.push_str(&format!("Compile: {SCRIPT_FILE} compiled.\n"));
    if !report.executed {
        text.push_str(&format!("Run: {name}: run(ctx) was not started.\n"));
    } else {
        let verdict = if report.passed { "passed" } else { "failed" };
        text.push_str(&format!("Run: run(ctx) against {name}: {verdict}.\n"));
        let mounts = if report.mounts.is_empty() {
            "none".to_string()
        } else {
            report.mounts.join(", ")
        };
        text.push_str(&format!("Mounted: {mounts}.\n"));
        // The latest fact for each device and trait, in the order they first appeared.
        let mut latest: Vec<(&str, &str, &Value)> = Vec::new();
        for fact in &report.facts {
            let key = (fact.device.as_str(), fact.schema.as_str());
            match latest.iter_mut().find(|(d, s, _)| (*d, *s) == key) {
                Some(slot) => slot.2 = &fact.payload,
                None => latest.push((key.0, key.1, &fact.payload)),
            }
        }
        text.push_str(&format!("Facts: {} emitted.\n", report.facts.len()));
        for (device, schema, payload) in latest.iter().take(32) {
            text.push_str(&format!("  {device} {schema} {payload}\n"));
        }
    }
    for failure in &report.failures {
        text.push_str(&format!("Failure: {failure}\n"));
    }
    write_lines(out, &text)
}

/// `wrath plugins test`.
pub fn test<W: Write>(
    dir: &Path,
    fixture: Option<&Path>,
    json: bool,
    out: &mut W,
) -> Result<(), Problem> {
    let loaded = match load(dir)? {
        LoadedIntegration::Script(script) => return test_script(&script, dir, fixture, json, out),
        LoadedIntegration::Legacy(loaded) => loaded,
    };
    if fixture.is_some() {
        return Err(Problem::usage(
            "fixture_unsupported",
            format!("--fixture runs an {SCRIPT_FILE} plugin; this folder has {MANIFEST_FILE}, which replays {REPLIES_FILE} instead."),
        ));
    }
    let derived = &loaded.derived;
    let replies = match read_optional_plain_file(dir, REPLIES_FILE, MAX_REPLIES_BYTES)
        .map_err(|e| Problem::failed("plugin_refused", sentence(&e.to_string())))?
    {
        Some(text) => Some(
            Replies::parse(&text).map_err(|e| Problem::failed("replies_refused", sentence(&e)))?,
        ),
        None => None,
    };
    let empty = Replies {
        now_ms: wrath_daemon::plugins::host::replies::DEFAULT_NOW_MS,
        seed: wrath_daemon::plugins::host::replies::DEFAULT_SEED,
        ..Replies::default()
    };
    let fixtures = replies.as_ref().unwrap_or(&empty);
    let problems = lint(derived, &loaded.codec, fixtures);
    let report = replay(derived, &loaded.codec, fixtures);
    let periods: Vec<(usize, u64)> = [1, derived.polls_per_tick, 32]
        .into_iter()
        .map(|n| (n, derived.read_period_secs(n)))
        .collect();
    let exports = loaded.codec.exports();
    if json {
        let document = json!({
            "id": derived.id,
            "name": derived.name,
            "connection": derived.connection(),
            "reaches": transport_words(derived),
            "capabilities": derived.capabilities,
            "polls_per_tick": derived.polls_per_tick,
            "read_periods": periods.iter().map(|(n, s)| json!({ "devices": n, "every_secs": s })).collect::<Vec<_>>(),
            "profiles": derived.profiles.iter().map(|(name, p)| (name.clone(), json!(p.traits.iter().map(|t| t.as_str().to_string()).collect::<Vec<_>>()))).collect::<serde_json::Map<String, Value>>(),
            "lint": problems,
            "replay": { "file": replies.is_some(), "now_ms": fixtures.now_ms, "seed": fixtures.seed, "passed": report.passed, "failures": report.failures },
        });
        crate::format::write_json(out, &document).map_err(io_problem)?;
    } else {
        let mut text = String::new();
        text.push_str(&format!(
            "{} ({}): {}
",
            derived.name, derived.id, derived.summary
        ));
        text.push_str(&format!(
            "Reaches {}, and reads up to {} devices a tick.
",
            transport_words(derived),
            derived.polls_per_tick
        ));
        text.push_str(
            "Capabilities, derived from plugin.toml:
",
        );
        for line in capability_lines(derived) {
            text.push_str(&format!(
                "  {line}
"
            ));
        }
        let table: Vec<String> = periods
            .iter()
            .map(|(n, s)| format!("{s} s with {n}"))
            .collect();
        text.push_str(&format!(
            "Each device is read every {}.
",
            table.join(", ")
        ));
        text.push_str(&profile_lines(derived));
        let mut functions = vec!["identify", "decodeState"];
        if exports.poll {
            functions.push("poll");
        }
        if exports.encode_command {
            functions.push("encodeCommand");
        }
        if exports.probe {
            functions.push("probe");
        }
        text.push_str(&format!(
            "{CODEC_FILE} defines {}.
",
            functions.join(", ")
        ));
        if problems.is_empty() {
            text.push_str(
                "Lint: the codec fits its profiles.
",
            );
        } else {
            for p in &problems {
                text.push_str(&format!(
                    "Lint: {p}
"
                ));
            }
        }
        match &replies {
            None => text.push_str(&format!(
                "No {REPLIES_FILE}: nothing to replay.
"
            )),
            Some(r) => {
                text.push_str(&format!(
                    "Replayed {REPLIES_FILE} with a test clock at {} and seed {}: {} held",
                    r.now_ms, r.seed, report.passed
                ));
                if report.failures.is_empty() {
                    text.push_str(
                        ".
",
                    );
                } else {
                    text.push_str(&format!(
                        ", {} did not:
",
                        report.failures.len()
                    ));
                    for f in &report.failures {
                        text.push_str(&format!(
                            "  {f}
"
                        ));
                    }
                }
            }
        }
        write_lines(out, &text)?;
    }
    if !problems.is_empty() {
        return Err(Problem::failed(
            "lint_failed",
            format!("The codec does not fit {MANIFEST_FILE}: {}", problems[0]),
        ));
    }
    if !report.ok() {
        return Err(Problem::failed(
            "replay_failed",
            format!(
                "{} of the recorded replies did not hold. The first: {}",
                report.failures.len(),
                report.failures[0]
            ),
        ));
    }
    Ok(())
}

/// Whether the range `inner` lies inside one of `outer`.
fn cidr_inside(inner: &str, outer: &[String]) -> bool {
    let Some((net, prefix)) = wrath_core::parse_ipv4_cidr(inner) else {
        return false;
    };
    outer
        .iter()
        .filter_map(|o| wrath_core::parse_ipv4_cidr(o))
        .any(|(o_net, o_prefix)| {
            let mask = if o_prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(o_prefix))
            };
            prefix >= o_prefix && (net & mask) == (o_net & mask)
        })
}

/// Whether `old` already allows everything `cap` does: a narrower range, fewer ports, a
/// slower timer or a smaller store is no escalation.
fn covered(cap: &SandboxCapability, old: &[SandboxCapability]) -> bool {
    old.iter().any(|o| match (cap, o) {
        (
            SandboxCapability::UdpLan {
                cidrs,
                ports,
                broadcast,
            },
            SandboxCapability::UdpLan {
                cidrs: oc,
                ports: op,
                broadcast: ob,
            },
        ) => {
            cidrs.iter().all(|c| cidr_inside(c, oc))
                && ports.iter().all(|p| op.contains(p))
                && (!broadcast || *ob)
        }
        (
            SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }),
            SandboxCapability::Egress(EgressRule::LocalOnly { cidrs: oc }),
        ) => cidrs.iter().all(|c| cidr_inside(c, oc)),
        (
            SandboxCapability::Egress(EgressRule::HostPattern { hosts }),
            SandboxCapability::Egress(EgressRule::HostPattern { hosts: oh }),
        ) => hosts.iter().all(|h| oh.contains(h)),
        (
            SandboxCapability::Timer { min_interval_ms },
            SandboxCapability::Timer {
                min_interval_ms: om,
            },
        ) => min_interval_ms >= om,
        (SandboxCapability::Kv { max_bytes }, SandboxCapability::Kv { max_bytes: ob }) => {
            max_bytes <= ob
        }
        _ => cap == o,
    })
}

/// How a plugin talks to its devices. `Derived` keeps TCP and MQTT behind a placeholder
/// transport, and the capabilities show neither an HTTP or TCP port nor a cloud URL's port.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Endpoint {
    Mqtt(String),
    Tcp(u16, TcpFraming),
    RawTcp(u16),
    Udp(u16),
    LanHttp { port: u16, tls: bool },
    Https(String),
}

impl Endpoint {
    fn of(loaded: &LoadedIntegration) -> Self {
        let derived = derived_of(loaded);
        let (tls, raw) = match loaded {
            LoadedIntegration::Script(s) => (s.uses_tls(), s.raw_tcp()),
            LoadedIntegration::Legacy(_) => (false, false),
        };
        if let Some(field) = &derived.mqtt_topic_field {
            return Self::Mqtt(field.clone());
        }
        if let Some(tcp) = &derived.tcp {
            return if raw {
                Self::RawTcp(tcp.port)
            } else {
                Self::Tcp(tcp.port, tcp.framing)
            };
        }
        match &derived.transport {
            Transport::Udp { port } => Self::Udp(*port),
            Transport::LanHttp { port } => Self::LanHttp { port: *port, tls },
            Transport::CloudHttp { base_url, host } => Self::Https(url_origin(base_url, host)),
        }
    }

    fn words(&self, derived: &Derived) -> String {
        match self {
            Self::Mqtt(_) => mqtt_line(derived).unwrap_or_default(),
            Self::RawTcp(port) => format!("TCP port {port} on your own network (raw, no framing)"),
            Self::LanHttp { port, tls: true } => format!("HTTPS port {port} on your own network"),
            Self::Https(origin) => format!("HTTPS to {origin}"),
            Self::Tcp(..) | Self::Udp(_) | Self::LanHttp { .. } => transport_words(derived),
        }
    }
}

/// A checked URL's host and port. Text that does not parse stands for itself.
fn url_origin(url: &str, host: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(parsed) => format!(
            "{}:{}",
            parsed.host_str().unwrap_or(host),
            parsed.port_or_known_default().unwrap_or(443)
        ),
        Err(_) => url.to_string(),
    }
}

fn stream_line(derived: &Derived) -> Option<String> {
    derived.http.stream.as_ref().map(|stream| {
        let kind = match stream.kind {
            StreamKind::Sse => "server-sent events",
            StreamKind::Ws => "WebSocket",
        };
        format!("a lasting {kind} connection to each device")
    })
}

/// Settings the capabilities do not show, one fixed slot per role, with the words that
/// precede each value: where an OAuth plugin sends each sign-in credential, and which
/// discovered devices it follows. A value is compared only within its own slot, so two
/// roles swapping values is a change.
fn role_slots(derived: &Derived) -> [(&'static str, Option<String>); 4] {
    let oauth = derived.http.oauth.as_ref();
    let bootstrap = oauth.and_then(|o| o.bootstrap.as_ref());
    [
        (
            "sign-in credentials exchanged for tokens at",
            oauth.map(|o| url_origin(&o.token_url, "")),
        ),
        (
            "username and password sent to",
            bootstrap.map(|b| url_origin(&b.auth_code_url, "")),
        ),
        (
            "devices found on your network by mDNS service",
            derived.discovery.mdns.clone(),
        ),
        (
            "devices found on your network by SSDP search",
            derived.discovery.ssdp_st.clone(),
        ),
    ]
}

/// What `new` may reach or do that `old` may not (an escalation), and what changed otherwise.
fn capability_diff(
    old_plugin: &LoadedIntegration,
    new_plugin: &LoadedIntegration,
) -> (Vec<String>, Vec<String>) {
    let (old, new) = (derived_of(old_plugin), derived_of(new_plugin));
    let line = |c: &SandboxCapability| serde_json::to_string(c).unwrap_or_default();
    let mut added: Vec<String> = new
        .capabilities
        .iter()
        .filter(|c| !covered(c, &old.capabilities))
        .map(line)
        .collect();
    let mut removed: Vec<String> = old
        .capabilities
        .iter()
        .filter(|c| !new.capabilities.contains(c))
        .map(line)
        .collect();
    if new.http.cleartext && !old.http.cleartext {
        added.push("a secret crosses your network unencrypted (cleartext = true)".to_string());
    }
    let (before, after) = (Endpoint::of(old_plugin), Endpoint::of(new_plugin));
    if before != after {
        let said = after.words(new);
        // Turning TLS on for the same port only protects the traffic.
        let secured = matches!(
            (&before, &after),
            (
                Endpoint::LanHttp { port: o, tls: false },
                Endpoint::LanHttp { port: n, tls: true },
            ) if o == n
        );
        if !secured {
            added.push(said);
        }
        removed.push(before.words(old));
    }
    let (before, after) = (stream_line(old), stream_line(new));
    if before != after {
        added.extend(after);
        removed.extend(before);
    }
    for ((words, before), (_, after)) in role_slots(old).into_iter().zip(role_slots(new)) {
        if before != after {
            added.extend(after.map(|v| format!("{words} {v}")));
            removed.extend(before.map(|v| format!("{words} {v}")));
        }
    }

    // The hub grants these per plugin, whichever profile names them.
    let control = |s: &wrath_core::SchemaName| format!("devices take {s} commands");
    let (before, after) = (old.accepted_schemas(), new.accepted_schemas());
    added.extend(after.iter().filter(|s| !before.contains(s)).map(control));
    removed.extend(before.iter().filter(|s| !after.contains(s)).map(control));
    (added, removed)
}

/// Reloads the copied plugin and refuses it unless it is the one that was checked: the source
/// folder may have changed in between.
fn check_staged(checked: &LoadedIntegration, staging: &Path) -> Result<(), Problem> {
    let staged = load_integration(staging, None)
        .map_err(|e| Problem::failed("not_installed", sentence(&e.to_string())))?;
    let same = match (checked, &staged) {
        (LoadedIntegration::Legacy(a), LoadedIntegration::Legacy(b)) => {
            a.files.manifest_text == b.files.manifest_text
                && a.files.codec_text == b.files.codec_text
        }
        (LoadedIntegration::Script(a), LoadedIntegration::Script(b)) => a.spec() == b.spec(),
        _ => false,
    };
    if same {
        Ok(())
    } else {
        Err(Problem::failed(
            "not_installed",
            "The plugin changed while it was being installed. Nothing was replaced; run the command again.",
        ))
    }
}

fn copy_plain(from: &Path, to: &Path) -> Result<(), Problem> {
    let not_copied = |e: std::io::Error| {
        Problem::failed(
            "not_installed",
            format!(
                "Couldn't copy {} into the hub's plugins folder: {e}.",
                from.display()
            ),
        )
    };
    std::fs::copy(from, to).map(|_| ()).map_err(not_copied)
}

/// `wrath plugins install`.
pub fn install<W: Write>(
    dir: &Path,
    data: &Path,
    yes: bool,
    json: bool,
    out: &mut W,
) -> Result<(), Problem> {
    let loaded = load(dir)?;
    let derived = derived_of(&loaded);
    let script = matches!(loaded, LoadedIntegration::Script(_));
    let replies_text = if script {
        None
    } else {
        read_optional_plain_file(dir, REPLIES_FILE, MAX_REPLIES_BYTES)
            .map_err(|e| Problem::failed("plugin_refused", sentence(&e.to_string())))?
    };
    let folder = data.join(PLUGINS_DIR);
    if std::fs::symlink_metadata(&folder).is_ok() {
        plain_dir(&folder).map_err(|e| {
            Problem::failed(
                "not_installed",
                sentence(&format!("{e}; remove it by hand first")),
            )
        })?;
    }
    let target = folder.join(&derived.id);
    let installed = match std::fs::symlink_metadata(&target) {
        Ok(_) => {
            plain_dir(&target).map_err(|e| {
                Problem::failed(
                    "not_installed",
                    sentence(&format!("{e}; remove it by hand first")),
                )
            })?;
            load_integration(&target, None).ok()
        }
        Err(_) => None,
    };
    let (added, removed) = match &installed {
        Some(old) => capability_diff(old, &loaded),
        None => (capability_lines(derived), Vec::new()),
    };
    let updating = std::fs::symlink_metadata(&target).is_ok();
    if updating && !added.is_empty() && !yes {
        let mut text = format!(
            "{} may reach more than the copy installed now:
",
            derived.name
        );
        for line in &added {
            text.push_str(&format!(
                "  + {line}
"
            ));
        }
        if json {
            let document = json!({ "id": derived.id, "name": derived.name, "updated": false, "added": added, "removed": removed });
            crate::format::write_json(out, &document).map_err(io_problem)?;
        } else {
            out.write_all(text.as_bytes()).map_err(io_problem)?;
        }
        let mut problem = Problem::failed("needs_yes", format!("{} may reach more than the copy installed now. Run it again with --yes to allow that.", derived.name));
        problem.raw_exit = Some(2);
        return Err(problem);
    }
    std::fs::create_dir_all(&folder).map_err(|e| {
        Problem::failed(
            "not_installed",
            format!(
                "Couldn't make the hub's plugins folder {}: {e}.",
                folder.display()
            ),
        )
    })?;
    // Built beside the target in a hidden folder the hub never loads, then renamed into place.
    let stamp = std::process::id();
    let staging = folder.join(format!(".installing-{}-{stamp}", derived.id));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| {
        Problem::failed(
            "not_installed",
            format!("Couldn't write into {}: {e}.", folder.display()),
        )
    })?;
    let result = (|| {
        if script {
            copy_plain(&dir.join(SCRIPT_FILE), &staging.join(SCRIPT_FILE))?;
        } else {
            copy_plain(&dir.join(MANIFEST_FILE), &staging.join(MANIFEST_FILE))?;
            copy_plain(&dir.join(CODEC_FILE), &staging.join(CODEC_FILE))?;
        }
        if let Some(text) = &replies_text {
            std::fs::create_dir_all(staging.join("tests"))
                .map_err(|e| Problem::failed("not_installed", e.to_string()))?;
            std::fs::write(staging.join(REPLIES_FILE), text.as_bytes()).map_err(|e| {
                Problem::failed(
                    "not_installed",
                    format!(
                        "Couldn't copy {} into the hub's plugins folder: {e}.",
                        dir.join(REPLIES_FILE).display()
                    ),
                )
            })?;
        }
        // What was copied must load exactly as the source did.
        check_staged(&loaded, &staging)?;
        let old = folder.join(format!(".replaced-{}-{stamp}", derived.id));
        if updating {
            std::fs::rename(&target, &old).map_err(|e| {
                Problem::failed(
                    "not_installed",
                    format!("Couldn't move the installed copy aside: {e}."),
                )
            })?;
        }
        if let Err(e) = std::fs::rename(&staging, &target) {
            if updating {
                let _ = std::fs::rename(&old, &target);
            }
            return Err(Problem::failed(
                "not_installed",
                format!("Couldn't put the plugin in place: {e}."),
            ));
        }
        let _ = std::fs::remove_dir_all(&old);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result?;
    if json {
        let document = json!({ "id": derived.id, "name": derived.name, "installed": target, "updated": updating, "added": added, "removed": removed });
        crate::format::write_json(out, &document).map_err(io_problem)?;
    } else {
        let mut text = format!(
            "{} {} ({}) in {}.
",
            if updating { "Updated" } else { "Installed" },
            derived.name,
            derived.id,
            target.display()
        );
        for line in &added {
            text.push_str(&format!(
                "  + {line}
"
            ));
        }
        for line in &removed {
            text.push_str(&format!(
                "  - {line}
"
            ));
        }
        text.push_str(&format!(
            "Add it from the app, or with: wrath integrations add {}. A hub that is running uses a changed plugin once it restarts.
",
            derived.id
        ));
        write_lines(out, &text)?;
    }
    Ok(())
}

/// `wrath plugins list`.
pub fn list<W: Write>(data: &Path, json: bool, out: &mut W) -> Result<(), Problem> {
    let folder = data.join(PLUGINS_DIR);
    let installed_names: BTreeSet<String> = std::fs::read_dir(&folder)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| !n.starts_with('.'))
                .collect()
        })
        .unwrap_or_default();
    let saved_names: BTreeSet<String> = wrath_daemon::plugins::Plugins::new(data, None)
        .saved_ids()
        .into_iter()
        .collect();
    let all_names: BTreeSet<String> = installed_names.union(&saved_names).cloned().collect();
    let mut rows = Vec::new();
    for name in &all_names {
        let added = saved_names.contains(name);
        if !installed_names.contains(name) {
            rows.push(json!({
                "id": name,
                "added": true,
                "problem": format!("added, but its plugin folder is missing: install {name} again"),
            }));
            continue;
        }
        match load_integration(&folder.join(name), None) {
            Ok(loaded) if derived_of(&loaded).id == *name => {
                let derived = derived_of(&loaded);
                let (format, problem) = match &loaded {
                    LoadedIntegration::Script(_) => {
                        (SCRIPT_FILE, wrath_daemon::plugins::script_id_problem(name))
                    }
                    LoadedIntegration::Legacy(_) => (MANIFEST_FILE, None),
                };
                if let Some(problem) =
                    problem.or_else(|| wrath_daemon::plugins::id_problem(&derived.id, false))
                {
                    rows.push(json!({ "id": name, "added": added, "problem": problem }));
                } else {
                    rows.push(json!({
                        "id": name, "name": derived.name, "category": derived.category,
                        "connection": derived.connection(), "format": format, "added": added, "problem": null,
                    }));
                }
            }
            Ok(loaded) => rows.push(json!({ "id": name, "added": added, "problem": format!("the folder '{name}' holds the plugin '{}'", derived_of(&loaded).id) })),
            Err(e) => rows.push(json!({ "id": name, "added": added, "problem": e.to_string() })),
        }
    }
    if json {
        return crate::format::write_json(out, &json!({ "plugins": rows })).map_err(io_problem);
    }
    if rows.is_empty() {
        let text = format!(
            "No plugins in {}. Install one with: wrath plugins install DIR
",
            folder.display()
        );
        return out.write_all(text.as_bytes()).map_err(io_problem);
    }
    let mut text = String::new();
    for row in &rows {
        let id = row["id"].as_str().unwrap_or_default();
        match row["problem"].as_str() {
            Some(problem) => text.push_str(&format!(
                "{id}  not loaded: {}
",
                sentence(problem)
            )),
            None => text.push_str(&format!(
                "{id}  {}  {}  {}{}
",
                row["name"].as_str().unwrap_or_default(),
                row["category"].as_str().unwrap_or_default(),
                row["connection"].as_str().unwrap_or_default(),
                if row["added"] == json!(true) {
                    "  added"
                } else {
                    ""
                }
            )),
        }
    }
    write_lines(out, &text)
}

/// `wrath plugins remove`.
pub fn remove<W: Write>(id: &str, data: &Path, json: bool, out: &mut W) -> Result<(), Problem> {
    let plain_id = !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-');
    if !plain_id {
        return Err(Problem::usage(
            "invalid_argument",
            format!("'{id}' is not a plugin id."),
        ));
    }
    let target = data.join(PLUGINS_DIR).join(id);
    if std::fs::symlink_metadata(&target).is_err() {
        return Err(Problem::not_found(
            "unknown_plugin",
            format!(
                "No plugin called {id} is installed in {}.",
                data.join(PLUGINS_DIR).display()
            ),
        ));
    }
    // Saved settings live in the managed `integrations/<id>.toml` or, before migration, in
    // `plugin-settings/<id>.json`. Either one means the hub still runs the plugin.
    let saved = wrath_daemon::plugins::Plugins::new(data, None).saved_ids();
    if saved.iter().any(|saved| saved == id)
        || data.join(SETTINGS_DIR).join(format!("{id}.json")).exists()
    {
        return Err(still_added(id));
    }
    let meta = std::fs::symlink_metadata(&target)
        .map_err(|e| Problem::failed("not_removed", e.to_string()))?;
    let removed = if meta.file_type().is_symlink() || !meta.is_dir() {
        std::fs::remove_file(&target)
    } else {
        std::fs::remove_dir_all(&target)
    };
    removed.map_err(|e| {
        Problem::failed(
            "not_removed",
            format!("Couldn't remove {}: {e}.", target.display()),
        )
    })?;
    if json {
        crate::format::write_json(out, &json!({ "id": id, "removed": true })).map_err(io_problem)
    } else {
        out.write_all(
            format!(
                "Removed the plugin {id} from {}.
",
                data.join(PLUGINS_DIR).display()
            )
            .as_bytes(),
        )
        .map_err(io_problem)
    }
}

#[cfg(test)]
mod tests {
    use super::{capability_diff, check_staged, load, sentence, transport_words};
    use super::{LoadedIntegration, Problem, ScriptPackage, PLUGINS_DIR};
    use serde_json::Value;
    use std::path::Path;

    fn source(capabilities: &str, traits: &str) -> String {
        format!(
            r#"export const spec = {{
  id: "diff-meter", name: "Diff meter", category: "sensors", summary: "A test meter",
  capabilities: {{ {capabilities} }},
  profiles: {{ meter: [{traits}] }},
  fields: [{{ key: "topic", label: "MQTT topic", kind: "text", required: true }}],
}};
export async function run(ctx) {{}}
"#
        )
    }

    fn script(capabilities: &str, traits: &str) -> LoadedIntegration {
        compile(&source(capabilities, traits))
    }

    fn compile(text: &str) -> LoadedIntegration {
        let compiled = ScriptPackage::compile(text, None).unwrap_or_else(|e| panic!("{text}: {e}"));
        LoadedIntegration::Script(Box::new(compiled))
    }

    fn legacy(dir: &Path, transport: &str) -> LoadedIntegration {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("plugin.toml"),
            format!(
                r#"
id = "diff-strip"
name = "Diff Strip"
category = "lights"
summary = "A test strip"

{transport}

[discovery]
probe = '/state'
targets = "strips"

[profiles]
bulb = ["switch"]
"#
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("codec.js"),
            r#"
function identify(reply) { return []; }
function poll(dev) { return { id: 1, method: "get_state" }; }
function decodeState(dev, reply) { return { switch: { on: true } }; }
function encodeCommand(dev, cmd) { return { id: 2, method: "set_power" }; }
"#,
        )
        .unwrap();
        load(dir).unwrap()
    }

    fn added(old: &str, new: &str) -> Vec<String> {
        capability_diff(&script(old, r#""power""#), &script(new, r#""power""#)).0
    }

    fn adds(lines: &[String], words: &str) {
        assert!(lines.iter().any(|l| l.contains(words)), "{words}: {lines:?}");
    }

    #[test]
    fn changed_ports_and_transports_need_approval() {
        let http = "lanHttp: { port: 8080 }";
        let tcp = "tcp: { port: 8080 }";
        let udp = "udp: { port: 8080 }";
        let mqtt = r#"mqtt: { topicField: "topic" }"#;
        let cloud = r#"cloudHttp: { baseUrl: "https://api.example.com/v1" }"#;

        adds(&added(http, "lanHttp: { port: 9090 }"), "HTTP port 9090");
        adds(&added(http, tcp), "TCP port 8080");
        adds(&added(tcp, http), "HTTP port 8080");
        adds(&added(tcp, "tcp: { port: 9090 }"), "TCP port 9090");
        adds(&added(tcp, "tcp: { port: 8080, raw: true }"), "raw");
        adds(&added(http, udp), "UDP port 8080");
        adds(&added(udp, "udp: { port: 9090 }"), "UDP port 9090");
        adds(&added(http, mqtt), "MQTT subscribe");
        // MQTT is kept behind TCP port 1502; moving off it opens a real socket.
        adds(&added(mqtt, "tcp: { port: 1502 }"), "TCP port 1502");
        adds(&added(mqtt, "lanHttp: { port: 1502 }"), "HTTP port 1502");
        adds(
            &added(cloud, r#"cloudHttp: { baseUrl: "https://api.example.com:8443/v1" }"#),
            "api.example.com:8443",
        );
        adds(
            &added("lanHttp: { port: 8080, tls: true }", http),
            "HTTP port 8080",
        );

        for same in [
            added(http, http),
            added(http, "lanHttp: { port: 8080, tls: true }"),
            added(cloud, r#"cloudHttp: { baseUrl: "https://api.example.com:443/v2" }"#),
        ] {
            assert!(same.is_empty(), "{same:?}");
        }
    }

    #[test]
    fn newly_writable_traits_need_approval() {
        let http = "lanHttp: { port: 8080 }";
        let reads = script(http, r#""power""#);
        let more = script(http, r#""power", "temperature""#);
        let writes = script(http, r#""power", "switch", "television""#);

        assert!(capability_diff(&reads, &more).0.is_empty());
        let (granted, _) = capability_diff(&reads, &writes);
        adds(&granted, "switch@1");
        adds(&granted, "tv.request@1");
        let (granted, removed) = capability_diff(&writes, &reads);
        assert!(granted.is_empty(), "{granted:?}");
        adds(&removed, "switch@1");
    }

    #[test]
    fn added_or_changed_discovery_needs_approval() {
        let finds = |discovery: &str| {
            let text = source("lanHttp: { port: 8080 }", r#""power""#);
            compile(&text.replace(
                "profiles:",
                &format!("discovery: {{ {discovery} }}, profiles:"),
            ))
        };
        let none = finds("");
        let mdns = finds(r#"mdns: ["_meter._tcp"]"#);
        let other_mdns = finds(r#"mdns: ["_other._tcp"]"#);
        let ssdp = finds(r#"ssdpSt: "urn:example:meter:1""#);
        let other_ssdp = finds(r#"ssdpSt: "urn:example:meter:2""#);
        let both = finds(r#"mdns: ["_meter._tcp"], ssdpSt: "urn:example:meter:1""#);
        let same_selector = finds(r#"ssdpSt: "_meter._tcp""#);

        let found_mdns = "devices found on your network by mDNS service _meter._tcp";
        let found_ssdp = "devices found on your network by SSDP search urn:example:meter:1";
        for (old, new, expected) in [
            (&none, &mdns, found_mdns),
            (&ssdp, &both, found_mdns),
            (
                &mdns,
                &other_mdns,
                "devices found on your network by mDNS service _other._tcp",
            ),
            (&none, &ssdp, found_ssdp),
            (&mdns, &both, found_ssdp),
            (&mdns, &ssdp, found_ssdp),
            (
                &ssdp,
                &other_ssdp,
                "devices found on your network by SSDP search urn:example:meter:2",
            ),
            // The same text under the other protocol selects other devices.
            (
                &mdns,
                &same_selector,
                "devices found on your network by SSDP search _meter._tcp",
            ),
        ] {
            assert_eq!(capability_diff(old, new).0, [expected]);
        }

        assert_eq!(capability_diff(&both, &both), (vec![], vec![]));
        assert_eq!(
            capability_diff(&mdns, &none),
            (vec![], vec![found_mdns.to_string()])
        );
        assert_eq!(
            capability_diff(&both, &mdns),
            (vec![], vec![found_ssdp.to_string()])
        );
    }

    #[test]
    fn swapped_oauth_origins_need_approval() {
        let signs_in = |token: &str, bootstrap: &str, path: &str| {
            let capabilities = format!(
                r#"cloudHttp: {{ baseUrl: "https://api.example.com/v1", auth: {{
    scheme: "oauth2", clientId: "sample",
    tokenUrl: "https://{token}/{path}",
    authCodeUrl: "https://{bootstrap}/code",
    redirectUri: "https://api.example.com/callback",
    username: "field://topic", password: "secret://password",
  }} }}"#
            );
            compile(&source(&capabilities, r#""power""#).replace(
                "fields: [",
                r#"fields: [{ key: "password", label: "Password", kind: "secret" }, "#,
            ))
        };
        let token = |origin: &str| format!("sign-in credentials exchanged for tokens at {origin}");
        let password = |origin: &str| format!("username and password sent to {origin}");
        let (a, b) = ("auth.example.com", "login.example.com");
        let (at_a, at_b) = ("auth.example.com:443", "login.example.com:443");
        let old = signs_in(a, b, "token");

        assert_eq!(
            capability_diff(&old, &signs_in(b, a, "token")),
            (
                vec![token(at_b), password(at_a)],
                vec![token(at_a), password(at_b)],
            )
        );
        // Moving one credential onto the other's origin changes where it goes.
        assert_eq!(
            capability_diff(&old, &signs_in(a, a, "token")),
            (vec![password(at_a)], vec![password(at_b)])
        );
        assert_eq!(
            capability_diff(&old, &signs_in("auth.example.com:8443", b, "token")),
            (vec![token("auth.example.com:8443")], vec![token(at_a)])
        );
        assert_eq!(
            capability_diff(&old, &signs_in("auth.example.com:443", b, "oauth/token")),
            (vec![], vec![])
        );
    }

    fn install_json(dir: &Path, data: &Path) -> (Result<(), Problem>, Value) {
        let mut out = Vec::new();
        let result = super::install(dir, data, false, true, &mut out);
        let document = crate::problem::one_document(&out, result.as_ref().err());
        (result, serde_json::from_slice(&document).unwrap())
    }

    #[test]
    fn json_refusal_lists_the_added_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let (dir, data) = (tmp.path().join("src"), tmp.path().join("data"));
        std::fs::create_dir_all(&dir).unwrap();
        let first = source("lanHttp: { port: 8080 }", r#""power""#);
        std::fs::write(dir.join("index.js"), &first).unwrap();
        let (result, _) = install_json(&dir, &data);
        result.unwrap();

        let second = source("lanHttp: { port: 9090 }", r#""power""#);
        std::fs::write(dir.join("index.js"), second).unwrap();
        let (result, document) = install_json(&dir, &data);
        assert_eq!(result.unwrap_err().exit_code(), 2);
        assert_eq!(document["error"]["code"], "needs_yes", "{document}");
        assert_eq!(document["ok"], false);
        assert_eq!(
            document["added"][0], "HTTP port 9090 on your own network",
            "{document}"
        );
        let kept = data.join(PLUGINS_DIR).join("diff-meter/index.js");
        assert_eq!(std::fs::read_to_string(kept).unwrap(), first);
    }

    #[test]
    fn staged_copy_must_load_as_the_checked_plugin() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let http = "lanHttp: { port: 8080, tls: true }";
        let checked = script(http, r#""power""#);
        let refused = |checked: &LoadedIntegration| {
            assert_eq!(check_staged(checked, dir).unwrap_err().code, "not_installed");
        };

        refused(&checked);
        std::fs::write(dir.join("index.js"), source(http, r#""power""#)).unwrap();
        check_staged(&checked, dir).unwrap();
        let swapped = source("lanHttp: { port: 8080 }", r#""power""#);
        std::fs::write(dir.join("index.js"), swapped).unwrap();
        refused(&checked);

        std::fs::remove_file(dir.join("index.js")).unwrap();
        refused(&checked);
        let tcp = "[tcp]\nport = 18919";
        let original = legacy(dir, tcp);
        check_staged(&original, dir).unwrap();
        legacy(dir, "[tcp]\nport = 18920");
        refused(&original);
    }

    #[test]
    fn transport_words_describes_tcp_port_not_http() {
        let manifest = r#"
id = "tcp-strip"
name = "TCP Strip"
category = "lights"
summary = "Newline JSON-over-TCP strip"

[tcp]
port = 18919
framing = "newline"

[discovery]
probe = '{"id":0,"method":"identify"}'
targets = "strips"

[profiles]
bulb = ["switch"]
"#;
        let derived = wrath_daemon::plugins::host::PluginManifest::parse(manifest)
            .unwrap()
            .derive()
            .unwrap();
        let words = transport_words(&derived);
        assert!(words.contains("TCP port 18919 on your own network"), "{words}");
        assert!(!words.contains("HTTP port"), "{words}");
    }

    #[test]
    fn sentence_keeps_question_and_exclamation_marks() {
        assert_eq!(
            sentence("plugin.toml: 'colour' is not a standard trait; did you mean 'color'?"),
            "plugin.toml: 'colour' is not a standard trait; did you mean 'color'?"
        );
        assert_eq!(sentence("watch out!"), "Watch out!");
        assert_eq!(sentence("already ended."), "Already ended.");
        assert_eq!(sentence("plain message"), "Plain message.");
    }
}
