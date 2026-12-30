//! The plugin authoring contract, generated from the host's own constants and trait catalog.
//!
//! `wrath plugins spec` prints [`contract`] as JSON or [`render_markdown`] as a self-contained
//! guide. Every limit, trait and field here comes from the code the hub runs, so the guide
//! cannot drift from what `wrath plugins test` and the hub accept.

use serde::Serialize;
use wrath_adapter_sdk::schemas::traits::{FieldType, TraitControl, TraitSpec, Unit};

use crate::manifest::{
    FieldKind, CATEGORIES, CLOUD_TIMEOUT, DEFAULT_LAN_CIDRS, LAN_HTTP_TIMEOUT, MAX_FIELDS,
    MAX_PROFILES, PLUGIN_KV_BYTES, TCP_TIMEOUT, UDP_TIMEOUT,
};
use crate::package::{MAX_CODEC_BYTES, MAX_MANIFEST_BYTES, SCRIPT_FILE};

/// Bumped when a field of the contract changes meaning or goes away.
pub const SCHEMA_VERSION: u32 = 1;

/// Bundled integrations that work unchanged under a new id.
pub const PORTABLE_TEMPLATES: &[&str] = &[
    "august-yale",
    "came-connect",
    "ecobee",
    "govee-cloud",
    "lifx",
    "nuki",
    "rachio",
    "ring",
    "schlage",
    "somfy-tahoma",
    "tesla",
    "ups",
    "wled",
    "yeelight",
];

/// Everything an author, human or agent, needs to write an `index.js` plugin.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginContract {
    pub schema_version: u32,
    pub format: &'static str,
    pub file: &'static str,
    pub exports: Vec<&'static str>,
    pub spec_properties: Vec<Item>,
    pub categories: Vec<&'static str>,
    pub limits: Limits,
    pub rules: Vec<&'static str>,
    pub transports: Vec<TransportInfo>,
    pub field_kinds: Vec<Item>,
    pub field_properties: Vec<Item>,
    pub helpers: Vec<Item>,
    pub fixture: FixtureInfo,
    pub traits: Vec<TraitInfo>,
    /// Traits a profile may name besides `traits`: `connection_status` and the services.
    pub service_traits: Vec<ServiceTraitInfo>,
    pub portable_templates: Vec<&'static str>,
    pub commands: Vec<Item>,
}

/// A name and what it means.
#[derive(Debug, Clone, Serialize)]
pub struct Item {
    pub name: String,
    pub note: &'static str,
}

fn item(name: impl Into<String>, note: &'static str) -> Item {
    Item {
        name: name.into(),
        note,
    }
}

/// The host's limits, read from the constants it enforces.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    pub max_source_bytes: u64,
    pub max_spec_bytes: u64,
    pub spec_compile_timeout_ms: u64,
    pub spec_heap_bytes: u64,
    pub run_heap_bytes: u64,
    pub run_slice_ms: u64,
    pub max_output_bytes: usize,
    pub kv_bytes: u32,
    pub max_kv_key_bytes: usize,
    pub max_profiles: usize,
    pub max_fields: usize,
    pub max_devices: usize,
    pub max_device_id_len: usize,
    pub max_egress_hosts: usize,
    pub network_calls_per_sec: u32,
    pub input_wait_secs: u64,
    pub max_http_body_bytes: usize,
    pub lan_http_timeout_ms: u64,
    pub cloud_http_timeout_ms: u64,
    pub tcp_timeout_ms: u64,
    pub udp_timeout_ms: u64,
    pub max_tcp_frame_bytes: usize,
    pub max_datagram_bytes: usize,
    pub min_tcp_port: u16,
    pub min_udp_port: u16,
    pub mqtt_max_payload_bytes: usize,
    pub default_lan_cidrs: Vec<&'static str>,
    pub fixture_max_bytes: usize,
    pub fixture_max_items: usize,
    pub fixture_default_deadline_ms: u64,
    pub fixture_min_deadline_ms: u64,
    pub fixture_max_deadline_ms: u64,
}

/// One `spec.capabilities` key.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportInfo {
    pub name: &'static str,
    /// `local` or `internet`.
    pub scope: &'static str,
    pub spec_key: &'static str,
    pub ctx_binding: &'static str,
    pub fixture_supported: bool,
    /// The fixture list that feeds this transport, when it runs offline.
    pub fixture_input: Option<&'static str>,
    pub options: Vec<&'static str>,
    pub notes: &'static str,
}

/// `tests/fixture.json`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FixtureInfo {
    pub file: &'static str,
    pub fields: Vec<Item>,
}

/// A service trait (or `connection_status`) a profile may name: the schema it publishes and
/// the request it takes, if any.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceTraitInfo {
    pub name: &'static str,
    pub schema: &'static str,
    pub request: Option<&'static str>,
}

fn service_traits() -> Vec<ServiceTraitInfo> {
    let mut out = vec![ServiceTraitInfo {
        name: "connection_status",
        schema: "connection_status@1",
        request: None,
    }];
    for &name in crate::traits::SERVICE_TRAITS {
        if let Some((schema, request)) = crate::traits::service(name) {
            out.push(ServiceTraitInfo { name, schema, request });
        }
    }
    out
}

/// One trait a profile may name.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraitInfo {
    pub name: &'static str,
    pub version: u16,
    pub schema: String,
    pub description: &'static str,
    pub retention: String,
    pub device_kind: String,
    pub writable: bool,
    pub actuates: bool,
    pub summary_fields: Vec<&'static str>,
    pub fields: Vec<TraitField>,
}

/// One payload field of a trait.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraitField {
    pub canonical: &'static str,
    pub aliases: Vec<&'static str>,
    pub ty: String,
    pub required: bool,
    pub writable: bool,
    pub description: &'static str,
}

/// The serde name of a unit-like enum value (`retained`, `garage_door`, `text`).
fn word<T: Serialize>(value: T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn unit_name(unit: Unit) -> Option<&'static str> {
    Some(match unit {
        Unit::None => return None,
        Unit::Celsius => "celsius",
        Unit::Percent => "percent",
        Unit::Watts => "watts",
        Unit::WattHours => "watt-hours",
        Unit::KilowattHours => "kWh",
        Unit::Lux => "lux",
        Unit::Volts => "volts",
        Unit::Kelvin => "kelvin",
        Unit::Seconds => "seconds",
    })
}

/// `bool`, `string`, `enum(a|b)` or `number` with its unit, range and step.
fn type_name(ty: FieldType) -> String {
    match ty {
        FieldType::Bool => "bool".into(),
        FieldType::String => "string".into(),
        FieldType::Enum(values) => format!("enum({})", values.join("|")),
        FieldType::Number { unit, bounds, step } => {
            let mut parts = Vec::new();
            if let Some(name) = unit_name(unit) {
                parts.push(name.to_string());
            }
            if let Some(b) = bounds {
                parts.push(format!("{}..{}", b.min, b.max));
            }
            if let Some(step) = step {
                parts.push(format!("step {step}"));
            }
            if parts.is_empty() {
                "number".into()
            } else {
                format!("number ({})", parts.join(", "))
            }
        }
    }
}

fn trait_info(t: &TraitSpec) -> TraitInfo {
    let (writable, actuates) = match t.control {
        TraitControl::ReadOnly => (false, false),
        TraitControl::Writable {
            actuates_physical_mechanism,
            ..
        } => (true, actuates_physical_mechanism),
    };
    TraitInfo {
        name: t.name,
        version: t.version,
        schema: format!("{}@{}", t.name, t.version),
        description: t.description,
        retention: word(t.retention),
        device_kind: word(t.device_kind),
        writable,
        actuates,
        summary_fields: t.summary_fields.to_vec(),
        fields: t
            .fields
            .iter()
            .map(|f| TraitField {
                canonical: f.canonical,
                aliases: f.aliases.to_vec(),
                ty: type_name(f.ty),
                required: f.required,
                writable: f.writable,
                description: f.description,
            })
            .collect(),
    }
}

fn field_kind_note(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::Text => "One line of text. An mqtt plugin's topicField must name a top-level text field.",
        FieldKind::Secret => "Sealed in the hub's vault; the script never sees it. Reference it as secret://<key> in headers, query or auth. Not allowed inside a group.",
        FieldKind::Host => "An IPv4 address on the local network, as the host item of the group named by discovery.targetsField.",
        FieldKind::Number => "A number.",
        FieldKind::Toggle => "On or off.",
        FieldKind::Select => "One of options (required, non-empty).",
        FieldKind::Group => "A list of rows; items holds its fields (no group or secret items). The group named by discovery.targetsField needs a host item and becomes ctx.targets.",
    }
}

const FIELD_KINDS: [FieldKind; 7] = [
    FieldKind::Text,
    FieldKind::Secret,
    FieldKind::Host,
    FieldKind::Number,
    FieldKind::Toggle,
    FieldKind::Select,
    FieldKind::Group,
];

/// The contract, built from the host's constants and its trait catalog.
pub fn contract() -> PluginContract {
    let mut traits: Vec<TraitInfo> = crate::traits::ALL_TRAITS
        .iter()
        .map(|&t| trait_info(t))
        .collect();
    traits.sort_by(|a, b| a.name.cmp(b.name));
    traits.dedup_by(|a, b| a.name == b.name);

    PluginContract {
        schema_version: SCHEMA_VERSION,
        format: "single-file-index-js",
        file: SCRIPT_FILE,
        exports: vec!["spec", "run(ctx)"],
        spec_properties: vec![
            item("id", "Lowercase letters, digits and dashes, starting with a letter, at most 32 characters. Must match the folder name and must not be a bundled or hub id."),
            item("name", "Display name."),
            item("summary", "One line."),
            item("category", "One of categories."),
            item("capabilities", "Exactly one transport key, plus egressHosts beside cloudHttp."),
            item("profiles", "Profile name to a list of trait names, such as { meter: [\"power\"] }."),
            item("fields", "The setup form: a list of { key, label, kind, required, help, options, items }."),
            item("discovery", "Optional: { targetsField, mdns: [\"_x._tcp\"], ssdpSt, broadcast, every_secs }."),
            item("ranges", "Optional: { kelvin: [low, high] } for color_temp."),
        ],
        categories: CATEGORIES.to_vec(),
        limits: Limits {
            max_source_bytes: MAX_CODEC_BYTES,
            max_spec_bytes: MAX_MANIFEST_BYTES,
            spec_compile_timeout_ms: crate::script_spec::SPEC_TIMEOUT_MS,
            spec_heap_bytes: crate::script_spec::SPEC_HEAP_BYTES,
            run_heap_bytes: crate::async_runtime::HEAP_BYTES,
            run_slice_ms: crate::psychoscript::SLICE_MS,
            max_output_bytes: crate::psychoscript::MAX_OUTPUT_BYTES,
            kv_bytes: PLUGIN_KV_BYTES,
            max_kv_key_bytes: crate::kv::MAX_KEY_BYTES,
            max_profiles: MAX_PROFILES,
            max_fields: MAX_FIELDS,
            max_devices: crate::engine::MAX_DEVICES,
            max_device_id_len: crate::engine::MAX_SLUG_LEN,
            max_egress_hosts: crate::script_spec::MAX_EGRESS_HOSTS,
            network_calls_per_sec: crate::async_runtime::NETWORK_CALLS_PER_SEC,
            input_wait_secs: crate::async_runtime::INPUT_WAIT_SECS,
            max_http_body_bytes: crate::async_runtime::MAX_HTTP_BODY_BYTES,
            lan_http_timeout_ms: millis(LAN_HTTP_TIMEOUT),
            cloud_http_timeout_ms: millis(CLOUD_TIMEOUT),
            tcp_timeout_ms: millis(TCP_TIMEOUT),
            udp_timeout_ms: millis(UDP_TIMEOUT),
            max_tcp_frame_bytes: crate::tcp::MAX_TCP_FRAME_BYTES,
            max_datagram_bytes: crate::udp::MAX_DATAGRAM_BYTES,
            min_tcp_port: crate::tcp::MIN_TCP_LAN_PORT,
            min_udp_port: wrath_core::MIN_UDP_LAN_PORT,
            mqtt_max_payload_bytes: crate::fixture::MAX_MQTT_BYTES,
            default_lan_cidrs: DEFAULT_LAN_CIDRS.to_vec(),
            fixture_max_bytes: crate::fixture::MAX_FIXTURE_BYTES,
            fixture_max_items: crate::fixture::MAX_ITEMS,
            fixture_default_deadline_ms: crate::fixture::DEFAULT_DEADLINE_MS,
            fixture_min_deadline_ms: crate::fixture::MIN_DEADLINE_MS,
            fixture_max_deadline_ms: crate::fixture::MAX_DEADLINE_MS,
        },
        rules: vec![
            "A plugin is one folder holding index.js, which exports const spec and run(ctx). A folder with both index.js and plugin.toml is refused.",
            "spec is plain data: the hub evaluates only its initializer, without ctx, wrath or any other code. Declare it once, in its own const.",
            "Only declaration exports are supported (export const, export function). No imports.",
            "Declare exactly one transport in spec.capabilities. Local and internet access cannot mix.",
            "Only the declared transport's ctx namespace exists: an mqtt plugin has ctx.mqtt and no ctx.http, ctx.tcp or ctx.udp.",
            "A cloud plugin reaches only the exact hosts in egressHosts (or its baseUrl host), over HTTPS.",
            "A local plugin reaches only IPv4 addresses inside its private ranges (RFC 1918 unless narrowed with cidrs).",
            "An mqtt plugin receives whole messages on one exact topic from the hub's broker and cannot publish. The topic may not contain # or + wildcards.",
            "Secrets are fields of kind secret, referenced as secret://<key> in headers, query or auth. The script never reads their value.",
            "The id cannot be the id of a bundled integration or a name the hub keeps for itself.",
            "Every trait in a profile must be a trait or service trait listed below (connection_status included); emit only traits the device's profile declares, plus availability.",
            "Device ids are letters, digits, dashes and underscores; make one with wrath.deviceId(raw).",
            "No files, environment, modules or system clock: use ctx.clock, ctx.kv and ctx.crypto.",
        ],
        transports: vec![
            TransportInfo {
                name: "lanHttp",
                scope: "local",
                spec_key: "capabilities.lanHttp",
                ctx_binding: "ctx.http.fetch({ host, path, method, query, headers, body })",
                fixture_supported: true,
                fixture_input: Some("httpReplies"),
                options: vec!["port", "tls", "cidrs", "headers", "query", "auth", "cleartext"],
                notes: "host is an IPv4 address from ctx.targets. tls is true, { tofu: true }, { spkiSha256: hex } or { pinByHost: true }. Without tls, a secret in headers, query or basic/bearer auth is refused unless cleartext: true says the device offers nothing better; the setup screen then warns that it crosses the network unencrypted. cleartext cannot be combined with tls. A reply has status, headers, text, bytes, ok and json(). headersOnly: true on a GET returns an empty body and accepts replies up to 4 MiB, such as camera stills.",
            },
            TransportInfo {
                name: "cloudHttp",
                scope: "internet",
                spec_key: "capabilities.cloudHttp",
                ctx_binding: "ctx.http.fetch({ path, method, query, headers, body })",
                fixture_supported: true,
                fixture_input: Some("httpReplies"),
                options: vec!["baseUrl", "headers", "query", "auth", "egressHosts (beside cloudHttp)"],
                notes: "baseUrl is https://<host>; with egressHosts the baseUrl host must be one of them. auth is { scheme: \"bearer\", secret: \"secret://<key>\" }, basic, digest or oauth2.",
            },
            TransportInfo {
                name: "tcp",
                scope: "local",
                spec_key: "capabilities.tcp",
                ctx_binding: "ctx.tcp.connect({ host }), ctx.tcp.send({ bytes }), ctx.tcp.recv(), ctx.tcp.close()",
                fixture_supported: true,
                fixture_input: Some("tcpFrames"),
                options: vec!["port", "framing (newline | length_u32_be)", "raw", "secret", "cidrs"],
                notes: "One connection at a time. recv() returns one frame as bytes, or null when the device closed. In a fixture run only ctx.tcp.recv() exists, so guard connect and send with if (ctx.tcp.connect).",
            },
            TransportInfo {
                name: "udp",
                scope: "local",
                spec_key: "capabilities.udp",
                ctx_binding: "ctx.udp.send({ host, bytes }), ctx.udp.recv(), ctx.udp.broadcast({ bytes })",
                fixture_supported: false,
                fixture_input: None,
                options: vec!["port", "cidrs"],
                notes: "recv() returns { host, port, bytes }. broadcast exists only with discovery.broadcast. wrath plugins test compiles a UDP plugin without opening a socket and does not run it.",
            },
            TransportInfo {
                name: "mqtt",
                scope: "local",
                spec_key: "capabilities.mqtt",
                ctx_binding: "ctx.mqtt.recv()",
                fixture_supported: true,
                fixture_input: Some("mqttFrames"),
                options: vec!["topicField"],
                notes: "topicField (topic by default) names a top-level text field holding one exact topic. recv() returns the next message as bytes and throws while the broker is unreachable; wait and call it again.",
            },
        ],
        field_kinds: FIELD_KINDS
            .iter()
            .map(|k| item(word(k), field_kind_note(*k)))
            .collect(),
        field_properties: vec![
            item("key", "Lowercase letters, digits and underscores, starting with a letter, at most 48 characters."),
            item("label", "Shown in the form; required."),
            item("kind", "One of the kinds below."),
            item("required", "Optional, false by default."),
            item("help", "Optional hint under the field."),
            item("options", "select only."),
            item("items", "group only."),
        ],
        helpers: vec![
            item("ctx.settings", "The saved settings, without secrets."),
            item("ctx.targets", "Rows of the discovery.targetsField group, as { name, host }."),
            item("ctx.cloud", "true for a cloudHttp plugin."),
            item("ctx.bus.mount({ id, name, profile, host, data })", "Adds or updates a device."),
            item("ctx.bus.unmount(id)", "Removes a device."),
            item("ctx.bus.emit(id, trait, payload)", "Reports a reading; also answers a pending command for that trait."),
            item("ctx.bus.nextCommand(ms)", "Waits up to ms for a command { id, trait, payload, current, data }; null on timeout."),
            item("ctx.bus.refuse()", "Refuses the pending command."),
            item("ctx.discovery.nextEvent(ms)", "With automatic discovery: the next sighting { schema, payload }."),
            item("ctx.http.fetch(request)", "lanHttp and cloudHttp only."),
            item("ctx.tcp.connect, send, recv, close", "tcp only."),
            item("ctx.udp.send, recv, broadcast", "udp only."),
            item("ctx.mqtt.recv()", "mqtt only."),
            item("ctx.clock.now()", "Milliseconds since the epoch, from the hub."),
            item("ctx.clock.sleep(ms)", "Waits."),
            item("ctx.kv.get(key), set(key, json), delete(key)", "A small private store that survives restarts."),
            item("ctx.crypto", "random, sha256, md5, crc32, base64Encode, base64Decode, hexEncode, hexDecode."),
            item("ctx.log.warn(text), ctx.log.info(text), ctx.log.debug(text)", "One line in the hub's log: 256 bytes at most, 16 lines a second, credentials redacted."),
            item("wrath.rethrowBug(err)", "Rethrows a ReferenceError, TypeError, SyntaxError, RangeError or URIError; call it first in a catch."),
            item("wrath.errMessage(err)", "\"Name: message\" for an error, as text."),
            item("wrath.definePollingIntegration({ pollEveryMs, discover, discoverAll, poll, decode, actuate })", "Builds run(ctx) for polled devices."),
            item("wrath.numberSetting(settings, key, { min, max, fallback, whole }), wrath.intervalSetting(settings, { fallback, min })", "Checks a numeric setting or throws; the interval is poll_interval_secs in ms."),
            item("wrath.isRecord(value), wrath.replyHeader(reply, name), wrath.replyJson(reply), wrath.instant(text)", "Reads replies: an object check, a header in any case, JSON, and an ISO 8601 time as { ms, offsetMs }."),
            item("wrath.refreshForever(ctx, device, { everyMs, downAfter, read, idle, offline }), wrath.refusal(message, { down, retryMs })", "Mounts one read-only device and refreshes it, reporting availability."),
            item("wrath.deviceId(raw)", "A stable device id from any name or serial number."),
            item("wrath.backoff(attempt, initial, limit)", "A growing retry delay in ms."),
            item("wrath.confirmAfterWrite(ctx, write, read, matches)", "Writes once, then reads back until it matches."),
            item("wrath.udpRequest(ctx, host, bytes, decode)", "Sends a datagram and waits for a matching reply."),
            item("wrath.discoverUdp(ctx, bytes, identify)", "Probes targets (and broadcasts) and collects device records."),
            item("wrath.dsmr.telegram(input)", "Checks a DSMR P1 telegram's CRC; returns import_w, export_w, import_wh, export_wh."),
            item("wrath.upnp.{escapeXml, unescapeXml, tag, blocks, safePath, resolvePath}", "UPnP XML extraction and escaping, plus strict same-origin relative path checks."),
            item("wrath.lightReadings(percent, kelvin, rgb)", "Light facts from raw readings."),
            item("wrath.rgbToHs, wrath.hsToRgb, wrath.kelvinToMireds", "Color conversions."),
            item("wrath.cameraId(cameras, key, name, fallback)", "A unique camera slug."),
        ],
        fixture: FixtureInfo {
            file: crate::fixture::FIXTURE_FILE,
            fields: vec![
                item("settings", "The plugin's settings as the form saves them; a secret gets a dummy vault entry."),
                item("mqttFrames", "mqtt: messages for ctx.mqtt.recv(), as text or { \"base64\": \"...\" }."),
                item("tcpFrames", "tcp: frames for ctx.tcp.recv(), as text or { \"base64\": \"...\" }."),
                item("httpReplies", "lanHttp, cloudHttp: { method, pathContains, status, headers, body }; the first match answers."),
                item("commands", "{ device, schema, payload, refused } sent once the device is mounted."),
                item("deadlineMs", "The run's budget."),
                item("expectMounts", "Device ids that must be mounted."),
                item("expectFacts", "{ device, schema, contains }: some fact must hold every value in contains."),
            ],
        },
        traits,
        service_traits: service_traits(),
        portable_templates: PORTABLE_TEMPLATES.to_vec(),
        commands: vec![
            item("wrath plugins spec", "This guide; wrath --json plugins spec prints the contract as JSON."),
            item("wrath plugins new <id> --kind <lan-http|cloud-http|tcp|udp|mqtt> --out <dir>", "A working index.js and tests/fixture.json in <dir>/<id>."),
            item("wrath plugins test <dir>", "Compiles index.js and runs tests/fixture.json offline."),
            item("wrath plugins test <dir> --fixture <path>", "Runs another fixture."),
            item("wrath plugins install <dir>", "Checks the plugin and installs it into the hub's plugins folder."),
        ],
    }
}

fn md_cell(text: &str) -> String {
    text.replace('|', "\\|")
}

const EXAMPLE: &str = r#"```js
export const spec = {
  id: "my-meter", name: "My meter", category: "energy",
  summary: "Reads grid power from MQTT.",
  capabilities: { mqtt: { topicField: "topic" } },
  profiles: { meter: ["power"] },
  fields: [{ key: "topic", label: "MQTT topic", kind: "text", required: true }],
};

export async function run(ctx) {
  const id = wrath.deviceId("meter");
  await ctx.bus.mount({ id, name: "Meter", profile: "meter" });
  for (;;) {
    const message = JSON.parse(new TextDecoder().decode(await ctx.mqtt.recv()));
    await ctx.bus.emit(id, "power", { watts: message.watts });
  }
}
```
"#;

/// A self-contained Markdown authoring guide, generated from `c`.
pub fn render_markdown(c: &PluginContract) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = writeln!(s, "# Writing a Wrath plugin\n");
    let _ = writeln!(
        s,
        "Contract version {}, generated by `wrath plugins spec` from the hub's own checks. `wrath --json plugins spec` prints the same as JSON.\n",
        c.schema_version
    );
    s.push_str("## Start\n\n```sh\nwrath plugins new my-meter --kind mqtt\nwrath plugins test ./my-meter\nwrath plugins install ./my-meter\n```\n\n");
    for cmd in &c.commands {
        let _ = writeln!(s, "- `{}`: {}", cmd.name, cmd.note);
    }
    let exports: Vec<String> = c.exports.iter().map(|e| format!("`{e}`")).collect();
    let _ = writeln!(
        s,
        "\n## Shape\n\nOne file, `{}`, exporting {}.\n",
        c.file,
        exports.join(" and ")
    );
    s.push_str(EXAMPLE);
    s.push_str("\n`spec` properties:\n\n");
    for p in &c.spec_properties {
        let _ = writeln!(s, "- `{}`: {}", p.name, p.note);
    }
    let _ = writeln!(s, "\nCategories: {}.\n", c.categories.join(", "));

    s.push_str("## Rules\n\n");
    for rule in &c.rules {
        let _ = writeln!(s, "- {rule}");
    }

    s.push_str("\n## Transports\n\n| Key | Scope | ctx | Options | Fixture |\n| --- | --- | --- | --- | --- |\n");
    for t in &c.transports {
        let fixture = match t.fixture_input {
            Some(input) if t.fixture_supported => format!("`{input}`"),
            _ => "compile only".into(),
        };
        let _ = writeln!(
            s,
            "| `{}` | {} | `{}` | {} | {} |",
            t.name,
            t.scope,
            md_cell(t.ctx_binding),
            md_cell(&t.options.join(", ")),
            fixture
        );
    }
    s.push('\n');
    for t in &c.transports {
        let _ = writeln!(s, "- `{}`: {}", t.name, t.notes);
    }

    s.push_str("\n## Setup fields\n\n");
    for f in &c.field_properties {
        let _ = writeln!(s, "- `{}`: {}", f.name, f.note);
    }
    s.push_str("\nKinds:\n\n");
    for k in &c.field_kinds {
        let _ = writeln!(s, "- `{}`: {}", k.name, k.note);
    }

    s.push_str("\n## Helpers\n\n");
    for h in &c.helpers {
        let _ = writeln!(s, "- `{}`: {}", h.name, h.note);
    }

    let l = &c.limits;
    s.push_str("\n## Limits\n\n| Limit | Value |\n| --- | --- |\n");
    let rows: Vec<(&str, String)> = vec![
        ("index.js size", format!("{} bytes", l.max_source_bytes)),
        ("spec size, as JSON", format!("{} bytes", l.max_spec_bytes)),
        (
            "spec evaluation",
            format!(
                "{} ms CPU, {} bytes heap",
                l.spec_compile_timeout_ms, l.spec_heap_bytes
            ),
        ),
        ("run(ctx) heap", format!("{} bytes", l.run_heap_bytes)),
        ("run(ctx) CPU slice", format!("{} ms", l.run_slice_ms)),
        (
            "ctx.kv store",
            format!(
                "{} bytes, keys up to {} bytes",
                l.kv_bytes, l.max_kv_key_bytes
            ),
        ),
        (
            "profiles, fields",
            format!("{}, {}", l.max_profiles, l.max_fields),
        ),
        (
            "devices",
            format!(
                "{}, ids up to {} characters",
                l.max_devices, l.max_device_id_len
            ),
        ),
        ("egressHosts", format!("1 to {}", l.max_egress_hosts)),
        (
            "network operations",
            format!("{} per second", l.network_calls_per_sec),
        ),
        (
            "HTTP reply body",
            format!("{} bytes", l.max_http_body_bytes),
        ),
        (
            "timeouts",
            format!(
                "LAN HTTP {} ms, cloud {} ms, TCP {} ms, UDP {} ms",
                l.lan_http_timeout_ms, l.cloud_http_timeout_ms, l.tcp_timeout_ms, l.udp_timeout_ms
            ),
        ),
        ("ctx.mqtt.recv() wait", format!("{} s", l.input_wait_secs)),
        (
            "TCP frame, UDP datagram",
            format!(
                "{} bytes, {} bytes",
                l.max_tcp_frame_bytes, l.max_datagram_bytes
            ),
        ),
        (
            "lowest device port",
            format!("TCP {}, UDP {}", l.min_tcp_port, l.min_udp_port),
        ),
        (
            "MQTT message",
            format!("{} bytes", l.mqtt_max_payload_bytes),
        ),
        ("default LAN ranges", l.default_lan_cidrs.join(", ")),
        (
            "fixture",
            format!(
                "{} bytes, {} entries per list",
                l.fixture_max_bytes, l.fixture_max_items
            ),
        ),
        (
            "fixture deadlineMs",
            format!(
                "{} by default, {} to {}",
                l.fixture_default_deadline_ms, l.fixture_min_deadline_ms, l.fixture_max_deadline_ms
            ),
        ),
    ];
    for (name, value) in rows {
        let _ = writeln!(s, "| {name} | {value} |");
    }

    let _ = writeln!(s, "\n## Fixture (`{}`)\n", c.fixture.file);
    for f in &c.fixture.fields {
        let _ = writeln!(s, "- `{}`: {}", f.name, f.note);
    }

    s.push_str("\n## Traits\n\nUse the name in `profiles` and `ctx.bus.emit`; facts and fixtures use the schema.\n\n| Schema | Kind | Takes commands | Fields |\n| --- | --- | --- | --- |\n");
    for t in &c.traits {
        let fields: Vec<String> = t
            .fields
            .iter()
            .map(|f| {
                let mut text = format!("{}: {}", f.canonical, f.ty);
                if f.required {
                    text.push_str(", required");
                }
                if f.writable {
                    text.push_str(", writable");
                }
                text
            })
            .collect();
        let takes = match (t.writable, t.actuates) {
            (false, _) => "no",
            (true, false) => "yes",
            (true, true) => "yes, moves something",
        };
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {} |",
            t.schema,
            t.device_kind,
            takes,
            md_cell(&fields.join("; "))
        );
    }

    s.push_str("\n## Service traits\n\nA profile may also name these. Each publishes a fixed schema; some take a fixed request.\n\n| Name | Schema | Request |\n| --- | --- | --- |\n");
    for t in &c.service_traits {
        let _ = writeln!(
            s,
            "| `{}` | `{}` | {} |",
            t.name,
            t.schema,
            t.request.map_or_else(|| "none".to_string(), |r| format!("`{r}`"))
        );
    }

    let templates: Vec<String> = c
        .portable_templates
        .iter()
        .map(|t| format!("`{t}`"))
        .collect();
    let _ = writeln!(
        s,
        "\n## Bundled templates\n\nThese bundled integrations work unchanged under a new id: {}.",
        templates.join(", ")
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_supported_trait_is_in_the_contract_with_its_schema() {
        let c = contract();
        for t in crate::traits::ALL_TRAITS {
            let found = c
                .traits
                .iter()
                .find(|info| info.name == t.name)
                .unwrap_or_else(|| panic!("{} missing", t.name));
            assert_eq!(found.schema, format!("{}@{}", t.name, t.version));
            assert_eq!(found.fields.len(), t.fields.len());
        }
        let names: Vec<&str> = c.traits.iter().map(|t| t.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
    }

    #[test]
    fn service_traits_and_connection_status_are_in_the_contract_and_accepted() {
        let c = contract();
        let names: Vec<&str> = c.service_traits.iter().map(|t| t.name).collect();
        assert_eq!(names.len(), crate::traits::SERVICE_TRAITS.len() + 1);
        for name in ["connection_status", "notification", "television", "camera_snapshot"] {
            assert!(names.contains(&name), "{name}");
        }
        for t in &c.service_traits {
            let profile = wrath_core::DeviceProfile::new("device", [t.name]).expect(t.name);
            assert!(crate::traits::validate_profile(&profile).is_ok(), "{}", t.name);
        }
        let lan = c.transports.iter().find(|t| t.name == "lanHttp").unwrap();
        assert!(lan.options.contains(&"cleartext"));
        let text = render_markdown(&c);
        assert!(text.contains("notify.send.request@1"));
    }

    #[test]
    fn transports_say_what_ctx_has_and_what_runs_offline() {
        let c = contract();
        let names: Vec<&str> = c.transports.iter().map(|t| t.name).collect();
        assert_eq!(names, ["lanHttp", "cloudHttp", "tcp", "udp", "mqtt"]);
        let get = |n: &str| c.transports.iter().find(|t| t.name == n).unwrap();
        assert_eq!(get("mqtt").ctx_binding, "ctx.mqtt.recv()");
        assert!(get("mqtt").fixture_supported);
        assert!(!get("udp").fixture_supported);
        assert_eq!(get("cloudHttp").scope, "internet");
        assert_eq!(get("lanHttp").scope, "local");
        assert_eq!(c.limits.mqtt_max_payload_bytes, 8192);
        let kinds: Vec<&str> = c.field_kinds.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(
            kinds,
            ["text", "secret", "host", "number", "toggle", "select", "group"]
        );
        assert_eq!(c.portable_templates.len(), 14);
    }

    #[test]
    fn the_guide_is_plain_and_lists_common_traits() {
        let c = contract();
        let text = render_markdown(&c);
        assert!(!text.contains('\u{2014}'), "no em dash");
        assert!(!text.contains('\u{00B7}'), "no middle dot");
        for schema in ["power@1", "switch@1", "energy_daily@1"] {
            assert!(text.contains(schema), "{schema}");
        }
        assert!(text.contains("wrath plugins new"));
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(json["schemaVersion"], 1);
        assert_eq!(json["transports"][4]["ctxBinding"], "ctx.mqtt.recv()");
    }
}
