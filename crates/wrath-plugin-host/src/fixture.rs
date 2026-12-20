//! Run an `index.js` plugin offline against a small JSON fixture (`tests/fixture.json`).
//!
//! The plugin runs as a real [`ScriptAdapter`] under the SDK's test hub, with a test clock,
//! a private in-memory store and vault, and a bounded deadline. Inputs come only from the
//! fixture: MQTT and TCP frames through the receive-only input, HTTP replies through
//! [`ScriptAdapter::with_http_stub`]. Nothing reaches the network, a broker or the hub's vault.
//!
//! ```json
//! {
//!   "settings": { "topic": "meter/p1" },
//!   "mqttFrames": ["/METER\r\n...!ABCD\r\n"],
//!   "expectMounts": ["grid"],
//!   "expectFacts": [{ "device": "grid", "schema": "power@1", "contains": { "watts": 1230 } }]
//! }
//! ```

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::testing::TestHarness;
use wrath_adapter_vault::{
    EgressBroker, EgressRequest, EgressResponse, SecretEntry, SecretKind, SecretValue, VaultStore,
};
use wrath_core::{
    AdapterStatus, DeliveryClass, Event, EventKind, GrantTarget, Path, PathGlob, PrincipalId,
    Route, RouteFilter, Schema, SchemaName, SchemaPattern, SubscriberClass,
};

use crate::manifest::Transport;
use crate::{ManualClock, MemoryKv, ScriptAdapter, ScriptPackage, Target};

/// Where `wrath plugins test` looks for a fixture in a plugin's folder.
pub const FIXTURE_FILE: &str = "tests/fixture.json";
/// The largest fixture file read from disk.
pub const MAX_FIXTURE_BYTES: usize = 1024 * 1024;
/// The deadline when a fixture names none.
pub const DEFAULT_DEADLINE_MS: u64 = 2_000;
/// The shortest and longest deadline a fixture may ask for.
pub const MIN_DEADLINE_MS: u64 = 100;
pub const MAX_DEADLINE_MS: u64 = 15_000;
/// The most entries in any one fixture list.
pub const MAX_ITEMS: usize = 1024;
const MAX_FACTS: usize = 1024;
/// The hub drops larger MQTT messages, so a fixture may not rely on them.
pub const MAX_MQTT_BYTES: usize = 8192;

/// A frame: text as written, or bytes as `{ "base64": "..." }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Frame {
    Text(String),
    Bytes(Base64Frame),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Base64Frame {
    pub base64: String,
}

impl Frame {
    fn bytes(&self) -> Result<Vec<u8>, String> {
        match self {
            Frame::Text(text) => Ok(text.as_bytes().to_vec()),
            Frame::Bytes(frame) => STANDARD
                .decode(frame.base64.trim())
                .map_err(|_| "invalid base64".to_string()),
        }
    }
}

/// One canned answer to `ctx.http.fetch`. The first reply whose method and path match answers
/// the request, as often as it is asked.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpReply {
    /// `GET`, `POST` and so on; any method when left out.
    #[serde(default)]
    pub method: Option<String>,
    /// Matches when the request's path and query contain this text; any path when left out.
    #[serde(default)]
    pub path_contains: Option<String>,
    #[serde(default = "ok_status")]
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Text as written; any other JSON value is sent as JSON.
    #[serde(default)]
    pub body: Value,
}

fn ok_status() -> u16 {
    200
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UdpFrame {
    pub from: String,
    pub body: Frame,
}

/// A command sent to a mounted device once it appears.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FixtureCommand {
    /// The device path relative to the plugin, as mounted.
    pub device: String,
    /// `switch@1`, or `switch` for version 1.
    pub schema: String,
    #[serde(default)]
    pub payload: Value,
    /// The plugin is expected to refuse this command.
    #[serde(default)]
    pub refused: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectFact {
    pub device: String,
    pub schema: String,
    /// Every key here must match the fact's payload; numbers compare by value.
    #[serde(default)]
    pub contains: Value,
}

/// `tests/fixture.json`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptFixture {
    #[serde(default)]
    pub settings: Value,
    #[serde(default)]
    pub mqtt_frames: Vec<Frame>,
    #[serde(default)]
    pub http_replies: Vec<HttpReply>,
    #[serde(default)]
    pub tcp_frames: Vec<Frame>,
    #[serde(default)]
    pub udp_frames: Vec<UdpFrame>,
    #[serde(default)]
    pub commands: Vec<FixtureCommand>,
    #[serde(default)]
    pub deadline_ms: Option<u64>,
    #[serde(default)]
    pub expect_mounts: Vec<String>,
    #[serde(default)]
    pub expect_facts: Vec<ExpectFact>,
}

impl ScriptFixture {
    /// Parses a fixture, naming the field that is wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_FIXTURE_BYTES {
            return Err(format!(
                "the fixture is larger than {MAX_FIXTURE_BYTES} bytes"
            ));
        }
        let fixture: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let counts = [
            ("mqttFrames", fixture.mqtt_frames.len()),
            ("httpReplies", fixture.http_replies.len()),
            ("tcpFrames", fixture.tcp_frames.len()),
            ("udpFrames", fixture.udp_frames.len()),
            ("commands", fixture.commands.len()),
            ("expectMounts", fixture.expect_mounts.len()),
            ("expectFacts", fixture.expect_facts.len()),
        ];
        if let Some((name, _)) = counts.iter().find(|(_, n)| *n > MAX_ITEMS) {
            return Err(format!("{name} has more than {MAX_ITEMS} entries"));
        }
        if !(fixture.settings.is_null() || fixture.settings.is_object()) {
            return Err("settings must be an object".into());
        }
        Ok(fixture)
    }

    /// The run's wall-clock budget, between 100 ms and 15 s.
    pub fn deadline(&self) -> Duration {
        Duration::from_millis(
            self.deadline_ms
                .unwrap_or(DEFAULT_DEADLINE_MS)
                .clamp(MIN_DEADLINE_MS, MAX_DEADLINE_MS),
        )
    }
}

/// A fact the plugin emitted, with its device path relative to the plugin.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RecordedFact {
    pub device: String,
    pub schema: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FixtureReport {
    pub compiled: bool,
    pub executed: bool,
    pub passed: bool,
    /// Device paths relative to the plugin, sorted.
    pub mounts: Vec<String>,
    pub facts: Vec<RecordedFact>,
    pub failures: Vec<String>,
    /// Why `run(ctx)` stopped with an error, if it did.
    pub error: Option<String>,
    /// What the plugin wrote with `ctx.log`, as `level: text`, at most 64 lines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<String>,
}

/// `power@1` for `power`, as written otherwise.
fn schema_name(name: &str) -> String {
    if name.contains('@') {
        name.to_string()
    } else {
        format!("{name}@1")
    }
}

/// Whether `actual` holds every key and value of `expected`. Arrays match element by element.
pub fn json_contains(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .all(|(k, v)| a.get(k).is_some_and(|x| json_contains(x, v))),
        (Value::Array(a), Value::Array(e)) => {
            a.len() == e.len() && a.iter().zip(e).all(|(x, y)| json_contains(x, y))
        }
        (Value::Number(a), Value::Number(e)) => match (a.as_f64(), e.as_f64()) {
            (Some(a), Some(e)) => (a - e).abs() <= 1e-9 * e.abs().max(1.0),
            _ => a == e,
        },
        _ => actual == expected,
    }
}

fn hub() -> TestHarness {
    let harness = TestHarness::new();
    let mut all = vec![
        schemas::color_schema(),
        schemas::lock_schema(),
        schemas::battery_schema(),
        schemas::power_schema(),
        schemas::energy_schema(),
        schemas::energy_price_schema(),
        schemas::motion_schema(),
        schemas::availability_schema(),
        schemas::outlet_schema(),
        schemas::contact_schema(),
        schemas::valve_schema(),
        schemas::blind_schema(),
        schemas::media_player_schema(),
    ];
    for (name, key, retained) in [
        ("name@1", "name", true),
        ("number@1", "value", true),
        ("select@1", "option", true),
        ("button@1", "press", false),
    ] {
        if let Ok(schema) = SchemaName::parse(name) {
            all.push(
                Schema::new(schema, json!({ "type": "object", "required": [key] }))
                    .with_retained(retained),
            );
        }
    }
    all.extend(schemas::common_schemas());
    all.extend(crate::traits::service_schemas());
    for schema in all {
        let _ = harness.register_schema(schema);
    }
    harness
}

/// A dummy credential for each secret the fixture's settings name, in a vault of its own.
fn vault(script: &ScriptPackage, settings: &Value) -> Arc<VaultStore> {
    let store = Arc::new(VaultStore::in_memory());
    let derived = &script.derived;
    let mut hosts: Vec<String> = Target::from_settings(derived, settings)
        .into_iter()
        .map(|t| t.host)
        .collect();
    if let Transport::CloudHttp { host, .. } = &derived.transport {
        hosts.push(host.clone());
    }
    if hosts.is_empty() {
        hosts.push("127.0.0.1".into());
    }
    for field in &derived.secret_fields {
        if let Some(value) = settings.get(field).and_then(Value::as_str) {
            let _ = store.put(SecretEntry::new(
                script.manifest.principal.clone(),
                field.clone(),
                hosts.clone(),
                SecretKind::StaticToken,
                SecretValue::from_utf8(value),
                None,
            ));
        }
    }
    store
}

/// Each frame once, in order, then nothing: the plugin waits until the deadline.
fn feed(adapter: ScriptAdapter, frames: Vec<Vec<u8>>) -> ScriptAdapter {
    let frames = Arc::new(frames);
    let next = Arc::new(AtomicUsize::new(0));
    adapter.with_tcp_input(move || {
        let frame = frames.get(next.fetch_add(1, Ordering::Relaxed)).cloned();
        async move {
            match frame {
                Some(frame) => Some(frame),
                None => std::future::pending().await,
            }
        }
    })
}

fn decode(name: &str, frames: &[Frame], failures: &mut Vec<String>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (i, frame) in frames.iter().enumerate() {
        match frame.bytes() {
            Ok(bytes) if name == "mqttFrames" && bytes.len() > MAX_MQTT_BYTES => {
                let size = bytes.len();
                failures.push(format!(
                    "{name}[{i}]: {size} bytes is over the hub's MQTT limit of {MAX_MQTT_BYTES}"
                ));
            }
            Ok(bytes) => out.push(bytes),
            Err(e) => failures.push(format!("{name}[{i}]: {e}")),
        }
    }
    out
}

/// Answers each request from the first matching reply, and remembers the ones nothing matched.
fn http_stub(
    replies: Vec<HttpReply>,
    unmatched: Arc<Mutex<Vec<String>>>,
) -> impl Fn(&EgressRequest) -> Option<EgressResponse> + Send + Sync + 'static {
    move |req: &EgressRequest| {
        let target = url::Url::parse(&req.url)
            .map(|url| match url.query() {
                Some(query) => format!("{}?{query}", url.path()),
                None => url.path().to_string(),
            })
            .unwrap_or_else(|_| req.url.clone());
        let found = replies.iter().find(|reply| {
            reply
                .method
                .as_ref()
                .is_none_or(|m| m.eq_ignore_ascii_case(&req.method))
                && reply
                    .path_contains
                    .as_ref()
                    .is_none_or(|p| target.contains(p.as_str()))
        });
        let Some(reply) = found else {
            let mut list = unmatched.lock();
            let line = format!("{} {target}", req.method);
            if list.len() < 16 && !list.contains(&line) {
                list.push(line);
            }
            return None;
        };
        let body = match &reply.body {
            Value::Null => Vec::new(),
            Value::String(text) => text.as_bytes().to_vec(),
            other => other.to_string().into_bytes(),
        };
        Some(EgressResponse {
            status: reply.status,
            headers: reply
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
            body,
        })
    }
}

fn relative(prefix: &str, path: &Path) -> Option<String> {
    path.as_str()
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .map(str::to_string)
}

struct Run<'a> {
    harness: &'a TestHarness,
    prefix: String,
    principal: PrincipalId,
    facts: Vec<RecordedFact>,
}

impl Run<'_> {
    fn record(&mut self, event: Event) {
        if event.kind != EventKind::Fact
            || event.emitter != self.principal
            || self.facts.len() >= MAX_FACTS
        {
            return;
        }
        if let Some(device) = relative(&self.prefix, &event.path) {
            self.facts.push(RecordedFact {
                device,
                schema: event.schema.as_str().to_string(),
                payload: event.payload,
            });
        }
    }

    fn mounts(&self) -> Vec<String> {
        let Ok(glob) = PathGlob::new(format!("{}/**", self.prefix)) else {
            return Vec::new();
        };
        let mut mounts: Vec<String> = self
            .harness
            .bus()
            .paths()
            .match_glob(&glob)
            .into_iter()
            .filter_map(|(path, _)| relative(&self.prefix, &path))
            .collect();
        mounts.sort();
        mounts.dedup();
        mounts
    }

    fn missing(&self, fixture: &ScriptFixture) -> Vec<String> {
        let mounts = self.mounts();
        let mut failures = Vec::new();
        for device in &fixture.expect_mounts {
            if !mounts.contains(device) {
                let seen = if mounts.is_empty() {
                    "none".to_string()
                } else {
                    mounts.join(", ")
                };
                failures.push(format!(
                    "expected device {device} to be mounted; mounted: {seen}"
                ));
            }
        }
        for want in &fixture.expect_facts {
            let schema = schema_name(&want.schema);
            let seen: Vec<&RecordedFact> = self
                .facts
                .iter()
                .filter(|f| f.device == want.device && f.schema == schema)
                .collect();
            if seen
                .iter()
                .any(|f| want.contains.is_null() || json_contains(&f.payload, &want.contains))
            {
                continue;
            }
            let last: Vec<String> = seen
                .iter()
                .rev()
                .take(3)
                .map(|f| f.payload.to_string())
                .collect();
            let saw = if last.is_empty() {
                format!("saw no {schema} fact on {}", want.device)
            } else {
                format!("saw {}", last.join(", "))
            };
            failures.push(format!(
                "expected a {schema} fact on {} containing {}; {saw}",
                want.device, want.contains
            ));
        }
        failures
    }

    async fn command(&self, command: &FixtureCommand, budget: Duration) -> Option<String> {
        let schema = schema_name(&command.schema);
        let label = format!("command {schema} to {}", command.device);
        let Ok(name) = SchemaName::parse(&schema) else {
            return Some(format!("{label}: invalid schema name"));
        };
        let path = format!("{}/{}", self.prefix, command.device);
        let request = self.harness.request(path, name, command.payload.clone());
        match (tokio::time::timeout(budget, request).await, command.refused) {
            (Ok(Ok(_)), false) | (Ok(Err(_)), true) => None,
            (Ok(Ok(_)), true) => Some(format!("{label}: expected a refusal, but it was accepted")),
            (Ok(Err(e)), false) => Some(format!("{label}: {e}")),
            (Err(_), _) => Some(format!("{label}: no answer before the deadline")),
        }
    }
}

/// Runs `run(ctx)` against `fixture` until every expectation holds, the script stops, or the
/// deadline passes, then shuts the plugin down.
pub async fn run_script_fixture(pkg: &ScriptPackage, fixture: &ScriptFixture) -> FixtureReport {
    let mut report = FixtureReport {
        compiled: true,
        ..FixtureReport::default()
    };
    let derived = &pkg.derived;
    let mqtt = derived.mqtt_topic_field.is_some();
    let tcp = !mqtt && derived.tcp.is_some();
    let udp = !mqtt && !tcp && matches!(derived.transport, Transport::Udp { .. });
    let http = !mqtt && !tcp && !udp;
    let mut failures = Vec::new();
    for (name, given, fits) in [
        ("mqttFrames", !fixture.mqtt_frames.is_empty(), mqtt),
        ("tcpFrames", !fixture.tcp_frames.is_empty(), tcp),
        ("httpReplies", !fixture.http_replies.is_empty(), http),
        ("udpFrames", !fixture.udp_frames.is_empty(), udp),
    ] {
        if given && !fits {
            failures.push(format!(
                "{name} is set, but the plugin does not use that transport"
            ));
        }
    }
    if udp {
        // UDP plugins use real sockets; a fixture must never reach the network.
        failures.push("UDP plugins cannot run offline yet: run(ctx) was not started".into());
        report.failures = failures;
        return report;
    }
    let settings = if fixture.settings.is_null() {
        json!({})
    } else {
        fixture.settings.clone()
    };
    let broker = Arc::new(EgressBroker::new(vault(pkg, &settings)));
    let clock = Arc::new(ManualClock::new(
        crate::replies::DEFAULT_NOW_MS,
        crate::replies::DEFAULT_SEED,
    ));
    let store = Arc::new(MemoryKv::new());
    let logs = Arc::new(Mutex::new(Vec::new()));
    let mut adapter = ScriptAdapter::new(pkg.clone(), broker, store, settings)
        .with_clock(clock)
        .with_log_sink(logs.clone());
    let unmatched = Arc::new(Mutex::new(Vec::new()));
    if mqtt {
        let frames = decode("mqttFrames", &fixture.mqtt_frames, &mut failures);
        adapter = feed(adapter, frames);
    } else if tcp {
        let frames = decode("tcpFrames", &fixture.tcp_frames, &mut failures);
        adapter = feed(adapter, frames);
    } else {
        let stub = http_stub(fixture.http_replies.clone(), unmatched.clone());
        adapter = adapter.with_http_stub(stub);
    }

    let harness = hub();
    let prefix = derived.owned_prefix().as_str().to_string();
    let Ok(glob) = PathGlob::new(format!("{prefix}/**")) else {
        failures.push("invalid plugin path".into());
        report.failures = failures;
        return report;
    };
    let observer = harness.bus().subscribe(Route::observer(
        PrincipalId::root(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(glob), SchemaPattern::Any).with_retained(false),
        DeliveryClass::Latest { capacity: 1024 },
    ));
    let handle = match harness.mount_adapter(Arc::new(adapter)).await {
        Ok(handle) => handle,
        Err(e) => {
            failures.push(format!("the hub refused to start the plugin: {e}"));
            report.failures = failures;
            return report;
        }
    };
    report.executed = true;
    let mut run = Run {
        harness: &harness,
        prefix,
        principal: handle.principal.clone(),
        facts: Vec::new(),
    };
    let deadline = tokio::time::Instant::now() + fixture.deadline();
    let expects = !fixture.expect_mounts.is_empty() || !fixture.expect_facts.is_empty();
    let mut sent = 0;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            delivery = observer.recv() => match delivery {
                Some(delivery) => run.record(delivery.event),
                None => break,
            },
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        while let Some(delivery) = observer.try_recv() {
            run.record(delivery.event);
        }
        match harness.supervisor().status(&handle.principal) {
            Some(AdapterStatus::Failed { message }) => {
                report.error = Some(message);
                break;
            }
            Some(AdapterStatus::Stopped) => break,
            _ => {}
        }
        if let Some(command) = fixture.commands.get(sent) {
            if run.mounts().contains(&command.device) {
                let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
                failures.extend(run.command(command, budget).await);
                sent += 1;
            }
            continue;
        }
        if expects && run.missing(fixture).is_empty() {
            break;
        }
    }
    while let Some(delivery) = observer.try_recv() {
        run.record(delivery.event);
    }
    harness.shutdown();

    for command in fixture.commands.iter().skip(sent) {
        failures.push(format!(
            "command {} to {} was not sent: the device was not mounted before the deadline",
            schema_name(&command.schema),
            command.device
        ));
    }
    for line in unmatched.lock().iter() {
        failures.push(format!("HTTP {line} had no matching entry in httpReplies"));
    }
    failures.extend(run.missing(fixture));
    if let Some(error) = &report.error {
        failures.push(format!("run(ctx) stopped with an error: {error}"));
    }
    report.mounts = run.mounts();
    report.facts = run.facts;
    report.logs = std::mem::take(&mut *logs.lock());
    report.passed = failures.is_empty();
    report.failures = failures;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subset_matching_compares_numbers_by_value() {
        let fact = json!({"watts": 1230, "extra": {"a": 1.0, "b": [1, 2]}});
        assert!(json_contains(&fact, &json!({"watts": 1230.0})));
        assert!(json_contains(&fact, &json!({"extra": {"a": 1}})));
        assert!(json_contains(&fact, &json!({})));
        assert!(!json_contains(&fact, &json!({"watts": 9999})));
        assert!(!json_contains(&fact, &json!({"extra": {"b": [1]}})));
        assert!(!json_contains(&fact, &json!({"missing": null})));
    }

    #[test]
    fn unknown_fields_are_refused_with_their_name() {
        let error = ScriptFixture::parse(r#"{"mqttFrame": []}"#).unwrap_err();
        assert!(error.contains("mqttFrame"), "{error}");
        let text = r#"{"mqttFrames": ["a", {"base64": "YWI="}], "deadlineMs": 1}"#;
        let fixture = ScriptFixture::parse(text).unwrap();
        assert_eq!(fixture.mqtt_frames[1].bytes().unwrap(), b"ab");
        assert_eq!(fixture.deadline(), Duration::from_millis(100));
        assert!(ScriptFixture::parse(r#"{"settings": 3}"#).is_err());
    }
}
