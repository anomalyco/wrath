//! `wrath plugins new`: a small, working `index.js` for each transport, with a fixture that
//! `wrath plugins test` runs offline. The templates follow docs/plugins.md and the contract
//! `wrath plugins spec` prints; each one is compiled before it is written.

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde_json::json;
use wrath_daemon::plugins::host::fixture::{ScriptFixture, FIXTURE_FILE};
use wrath_daemon::plugins::host::package::SCRIPT_FILE;
use wrath_daemon::plugins::host::ScriptPackage;

use crate::problem::Problem;

/// The transport a new plugin uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PluginKind {
    /// HTTP to devices on your network, polled
    LanHttp,
    /// HTTPS to one cloud API with an API key
    CloudHttp,
    /// Lines a device on your network sends over TCP
    Tcp,
    /// Datagrams to devices on your network
    Udp,
    /// Messages on one MQTT topic, receive only
    Mqtt,
}

impl PluginKind {
    fn name(self) -> &'static str {
        match self {
            Self::LanHttp => "lan-http",
            Self::CloudHttp => "cloud-http",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Mqtt => "mqtt",
        }
    }

    fn files(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::LanHttp => (LAN_HTTP, Some(LAN_HTTP_FIXTURE)),
            Self::CloudHttp => (CLOUD_HTTP, Some(CLOUD_HTTP_FIXTURE)),
            Self::Tcp => (TCP, Some(TCP_FIXTURE)),
            Self::Udp => (UDP, None),
            Self::Mqtt => (MQTT, Some(MQTT_FIXTURE)),
        }
    }
}

const DEVICES_FIELD: &str = r#"  fields: [{
    key: "devices", label: "Devices", kind: "group", required: true,
    items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
    ],
  }],"#;

const LAN_HTTP: &str = r#"// A sensor on your network that answers HTTP. Every device in the setup form is read
// every 30 seconds. Change the path and decode() to match your device, then change
// tests/fixture.json to a real, redacted reply. See `wrath plugins spec` for every trait.
export const spec = {
  id: "{ID}",
  name: "{NAME}",
  category: "sensors",
  summary: "Reads temperature from HTTP sensors on your network.",
  capabilities: { lanHttp: { port: 80 } },
  discovery: { targetsField: "devices" },
  profiles: { sensor: ["temperature"] },
{DEVICES}
};

export const run = wrath.definePollingIntegration({
  pollEveryMs: 30000,
  // One device per address. Return more records for a device with several channels.
  discover: async (ctx, target) => [
    { id: wrath.deviceId(target.name || target.host), name: target.name || target.host, profile: "sensor" },
  ],
  poll: device => ({ host: device.host, path: "/status" }),
  decode: (device, reply) => {
    const celsius = reply.json().temperature_c;
    if (!Number.isFinite(celsius)) throw new Error("no temperature in the reply");
    return { temperature: { celsius } };
  },
});
"#;

const LAN_HTTP_FIXTURE: &str = r#"{
  "settings": { "devices": [{ "name": "Porch", "host": "10.0.0.40" }] },
  "httpReplies": [
    { "method": "GET", "pathContains": "/status", "body": { "temperature_c": 21.5 } }
  ],
  "expectMounts": ["porch"],
  "expectFacts": [
    { "device": "porch", "schema": "temperature@1", "contains": { "celsius": 21.5 } }
  ]
}
"#;

const CLOUD_HTTP: &str = r#"// A cloud API read with an API key. The key is sealed in the hub's vault and sent as a
// bearer token; the script never sees it. Change the host, path and the reading to match
// the service, then change tests/fixture.json to a real, redacted reply.
export const spec = {
  id: "{ID}",
  name: "{NAME}",
  category: "energy",
  summary: "Reads power from a cloud API.",
  capabilities: {
    cloudHttp: {
      baseUrl: "https://api.example.com",
      auth: { scheme: "bearer", secret: "secret://api_key" },
    },
    egressHosts: ["api.example.com"],
  },
  profiles: { meter: ["power"] },
  fields: [
    { key: "api_key", label: "API key", kind: "secret", required: true, help: "Create a key in the service's account settings." },
  ],
};

const POLL_MS = 60000;

export async function run(ctx) {
  const id = wrath.deviceId("meter");
  await ctx.bus.mount({ id, name: "{NAME}", profile: "meter" });
  let failures = 0;
  for (;;) {
    try {
      const reply = await ctx.http.fetch({ path: "/v1/meter" });
      if (!reply.ok) throw new Error("HTTP " + reply.status);
      const watts = reply.json().watts;
      if (!Number.isFinite(watts)) throw new Error("no watts in the reply");
      await ctx.bus.emit(id, "power", { watts });
      await ctx.bus.emit(id, "availability", { status: "up" });
      failures = 0;
    } catch {
      failures += 1;
      if (failures === 3) await ctx.bus.emit(id, "availability", { status: "down" });
    }
    // Wait for the next poll, longer after failures. A power meter takes no commands.
    const wait = failures ? wrath.backoff(failures, POLL_MS, 900000) : POLL_MS;
    if (await ctx.bus.nextCommand(wait)) await ctx.bus.refuse();
  }
}
"#;

const CLOUD_HTTP_FIXTURE: &str = r#"{
  "settings": { "api_key": "test-key" },
  "httpReplies": [
    { "method": "GET", "pathContains": "/v1/meter", "body": { "watts": 420 } }
  ],
  "expectMounts": ["meter"],
  "expectFacts": [
    { "device": "meter", "schema": "power@1", "contains": { "watts": 420 } }
  ]
}
"#;

const TCP: &str = r#"// A sensor on your network that sends one line of JSON per reading over TCP, such as
// {"celsius":21.5}. Change the port and decode() to match your device, then change
// tests/fixture.json to real, redacted lines. A device that waits to be asked needs
// ctx.tcp.send({ bytes, lf: true }) before each recv().
export const spec = {
  id: "{ID}",
  name: "{NAME}",
  category: "sensors",
  summary: "Reads temperature lines a sensor on your network sends over TCP.",
  capabilities: { tcp: { port: 7000, framing: "newline" } },
  discovery: { targetsField: "devices" },
  profiles: { sensor: ["temperature"] },
{DEVICES}
};

function decode(frame) {
  const reading = JSON.parse(new TextDecoder().decode(frame).trim());
  if (!Number.isFinite(reading.celsius)) throw new Error("no celsius in the line");
  return { celsius: reading.celsius };
}

export async function run(ctx) {
  // One connection at a time: this plugin reads the first device in the form.
  const target = ctx.targets[0];
  if (!target) throw new Error("add a device address in the setup form");
  const id = wrath.deviceId(target.name);
  await ctx.bus.mount({ id, name: target.name, profile: "sensor" });
  let failures = 0;
  for (;;) {
    try {
      // On the hub, connect first. In a fixture run, frames go straight to recv().
      if (ctx.tcp.connect) await ctx.tcp.connect({ host: target.host });
      for (;;) {
        const frame = await ctx.tcp.recv();
        if (frame === null) break;
        await ctx.bus.emit(id, "temperature", decode(frame));
        await ctx.bus.emit(id, "availability", { status: "up" });
        failures = 0;
      }
    } catch {
      failures += 1;
      if (failures === 3) await ctx.bus.emit(id, "availability", { status: "down" });
    }
    if (ctx.tcp.close) await ctx.tcp.close();
    await ctx.clock.sleep(wrath.backoff(failures, 1000, 60000));
  }
}
"#;

const TCP_FIXTURE: &str = r#"{
  "settings": { "devices": [{ "name": "Boiler", "host": "10.0.0.30" }] },
  "tcpFrames": ["{\"celsius\":48.5}"],
  "expectMounts": ["boiler"],
  "expectFacts": [
    { "device": "boiler", "schema": "temperature@1", "contains": { "celsius": 48.5 } }
  ]
}
"#;

const UDP: &str = r#"// Sensors on your network that answer the datagram "status" with one line of JSON, such
// as {"celsius":21.5}. Change the port, the request and reading() to match your device.
// `wrath plugins test` compiles a UDP plugin without opening a socket; it cannot run it
// offline yet, so check its first readings once it is added.
export const spec = {
  id: "{ID}",
  name: "{NAME}",
  category: "sensors",
  summary: "Reads temperature from UDP sensors on your network.",
  capabilities: { udp: { port: 4210 } },
  discovery: { targetsField: "devices" },
  profiles: { sensor: ["temperature"] },
{DEVICES}
};

function reading(reply) {
  try {
    const celsius = JSON.parse(new TextDecoder().decode(reply.bytes)).celsius;
    return Number.isFinite(celsius) ? { celsius } : null;
  } catch {
    return null;
  }
}

export const run = wrath.definePollingIntegration({
  pollEveryMs: 30000,
  discover: async (ctx, target) => [
    { id: wrath.deviceId(target.name || target.host), name: target.name || target.host, profile: "sensor" },
  ],
  // udpRequest ignores replies from other hosts and replies reading() does not recognise.
  poll: (device, ctx) => wrath.udpRequest(ctx, device.host, "status", reading),
  decode: (device, value) => ({ temperature: value }),
});
"#;

const MQTT: &str = r#"// A meter that publishes JSON such as {"watts":120} to one MQTT topic. The hub subscribes
// through its own broker and hands each message to ctx.mqtt.recv(); the plugin cannot
// publish. For a DSMR P1 telegram, read it with wrath.dsmr.telegram(message) instead.
// Change decode() to match your payload, then change tests/fixture.json to a real message.
export const spec = {
  id: "{ID}",
  name: "{NAME}",
  category: "energy",
  summary: "Reads power from JSON messages on an MQTT topic.",
  capabilities: { mqtt: { topicField: "topic" } },
  profiles: { meter: ["power"] },
  fields: [
    { key: "topic", label: "MQTT topic", kind: "text", required: true, help: "One exact topic, without # or + wildcards." },
  ],
};

function decode(message) {
  try {
    const watts = JSON.parse(new TextDecoder().decode(message)).watts;
    return Number.isFinite(watts) ? watts : undefined;
  } catch {
    return undefined;
  }
}

export async function run(ctx) {
  const id = wrath.deviceId("meter");
  await ctx.bus.mount({ id, name: "Meter", profile: "meter" });
  for (;;) {
    let message;
    try {
      message = await ctx.mqtt.recv();
    } catch {
      // The broker is unreachable or the topic is quiet: say so, wait, and listen again.
      await ctx.bus.emit(id, "availability", { status: "down" });
      await ctx.clock.sleep(5000);
      continue;
    }
    const watts = decode(message);
    if (watts === undefined) continue;
    await ctx.bus.emit(id, "power", { watts });
    await ctx.bus.emit(id, "availability", { status: "up" });
  }
}
"#;

const MQTT_FIXTURE: &str = r#"{
  "settings": { "topic": "home/meter/power" },
  "mqttFrames": ["{\"watts\":120}"],
  "expectMounts": ["meter"],
  "expectFacts": [
    { "device": "meter", "schema": "power@1", "contains": { "watts": 120 } }
  ]
}
"#;

/// `my-meter` reads as "My meter".
fn display_name(id: &str) -> String {
    let spaced = id.replace('-', " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The same shape the hub's loader asks of an id.
fn plain_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.ends_with('-')
}

/// The source of `index.js` and the fixture, if any, for `id`.
pub fn render(id: &str, kind: PluginKind) -> (String, Option<&'static str>) {
    let (source, fixture) = kind.files();
    let source = source
        .replace("{DEVICES}", DEVICES_FIELD)
        .replace("{ID}", id)
        .replace("{NAME}", &display_name(id));
    (source, fixture)
}

fn write_file(path: &Path, text: &str) -> Result<(), Problem> {
    std::fs::write(path, text).map_err(|e| {
        Problem::failed(
            "not_created",
            format!("Couldn't write {}: {e}.", path.display()),
        )
    })
}

/// `wrath plugins new`.
pub fn new<W: Write>(
    id: &str,
    kind: PluginKind,
    out_dir: Option<&Path>,
    json: bool,
    out: &mut W,
) -> Result<(), Problem> {
    if !plain_id(id) {
        return Err(Problem::usage(
            "invalid_argument",
            format!("'{id}' is not a plugin id: use one lowercase word of letters, digits and dashes, starting with a letter."),
        ));
    }
    if let Some(problem) = wrath_daemon::plugins::script_id_problem(id)
        .or_else(|| wrath_daemon::plugins::id_problem(id, false))
    {
        return Err(Problem::failed("plugin_refused", super::sentence(&problem)));
    }
    let parent = out_dir.unwrap_or(Path::new("."));
    let dir: PathBuf = parent.join(id);
    if std::fs::symlink_metadata(&dir).is_ok() {
        return Err(Problem::failed(
            "already_exists",
            format!(
                "{} already exists. Choose another id or --out folder; nothing was changed.",
                dir.display()
            ),
        ));
    }

    // Check the template the same way `wrath plugins test` will, before anything is written.
    let (source, fixture) = render(id, kind);
    ScriptPackage::compile(&source, None).map_err(|e| {
        Problem::failed(
            "template_broken",
            format!("The {} template does not compile: {e}.", kind.name()),
        )
    })?;
    if let Some(text) = fixture {
        ScriptFixture::parse(text).map_err(|e| {
            Problem::failed(
                "template_broken",
                format!("The {} fixture does not parse: {e}.", kind.name()),
            )
        })?;
    }

    std::fs::create_dir_all(parent).map_err(|e| {
        Problem::failed(
            "not_created",
            format!("Couldn't make {}: {e}.", parent.display()),
        )
    })?;
    std::fs::create_dir(&dir).map_err(|e| {
        Problem::failed(
            "not_created",
            format!("Couldn't make {}: {e}.", dir.display()),
        )
    })?;
    let mut files = vec![SCRIPT_FILE];
    let written = (|| {
        write_file(&dir.join(SCRIPT_FILE), &source)?;
        if let Some(text) = fixture {
            let path = dir.join(FIXTURE_FILE);
            if let Some(tests) = path.parent() {
                std::fs::create_dir_all(tests).map_err(|e| {
                    Problem::failed(
                        "not_created",
                        format!("Couldn't make {}: {e}.", tests.display()),
                    )
                })?;
            }
            write_file(&path, text)?;
            files.push(FIXTURE_FILE);
        }
        Ok(())
    })();
    if let Err(problem) = written {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(problem);
    }

    let shown = dir.display().to_string();
    let next = vec![
        format!("wrath plugins test {shown}"),
        format!("wrath plugins install {shown}"),
    ];
    let note = fixture.is_none().then_some(
        "No fixture: UDP plugins cannot run offline yet. wrath plugins test compile-checks a UDP plugin without opening a socket.",
    );
    if json {
        let document = json!({
            "id": id,
            "kind": kind.name(),
            "dir": dir,
            "files": files,
            "fixture": fixture.is_some(),
            "note": note,
            "next": next,
        });
        return crate::format::write_json(out, &document).map_err(super::io_problem);
    }
    let mut text = format!("Created {shown} ({}): {}.\n", kind.name(), files.join(", "));
    if let Some(note) = note {
        text.push_str(note);
        text.push('\n');
    }
    text.push_str("Next:\n");
    for line in &next {
        text.push_str(&format!("  {line}\n"));
    }
    text.push_str("Run wrath plugins spec for every trait, field, transport and limit.\n");
    super::write_lines(out, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_template_compiles_and_its_fixture_parses() {
        for kind in PluginKind::value_variants() {
            let (source, fixture) = render("my-thing", *kind);
            assert!(
                !source.contains("{ID}")
                    && !source.contains("{NAME}")
                    && !source.contains("{DEVICES}")
            );
            if let Err(e) = ScriptPackage::compile(&source, None) {
                panic!("{}: {e}", kind.name());
            }
            if let Some(text) = fixture {
                ScriptFixture::parse(text).unwrap();
            }
            assert_eq!(fixture.is_none(), *kind == PluginKind::Udp);
            for text in [source.as_str(), fixture.unwrap_or_default()] {
                assert!(!text.contains('\u{2014}') && !text.contains('\u{00B7}'));
            }
        }
    }

    #[test]
    fn ids_follow_the_loader() {
        assert!(plain_id("my-meter2"));
        let long = "a".repeat(33);
        for bad in ["", "My", "1meter", "meter-", "a_b", "../x", long.as_str()] {
            assert!(!plain_id(bad), "{bad}");
        }
        assert_eq!(display_name("my-meter"), "My meter");
    }
}
