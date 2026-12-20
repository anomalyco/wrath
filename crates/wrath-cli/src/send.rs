//! JSON commands read from a device's own schemas: `wrath send`, `wrath devices schema`, and
//! the fields `wrath set` takes beyond its everyday words (a thermostat's fan timer, say).
//!
//! The catalog of standard traits says which fields each schema takes. A schema the catalog
//! does not know (a custom plugin's, or one newer than this binary) is still listed and can
//! still be sent by name: the hub checks the payload, not this command.

use std::io::{Read, Write};

use serde_json::{json, Map, Value};
use wrath_core::safety::HazardClass;
use wrath_protocol::traits::{lookup, FieldSpec, FieldType, TraitControl, TraitSpec, Unit};
use wrath_protocol::{Device, DeviceKind, SchemaName};

use crate::cli::{SendArgs, WaitArgs};
use crate::everyday::{self, json_out, print, Confirm, Hub};
use crate::format::sanitize_terminal;
use crate::home::control::Planned;
use crate::home::find;
use crate::problem::Problem;

type Done = Result<(), Problem>;

/// The largest payload `wrath send -` reads from standard input.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Reads a payload from standard input, refusing more than [`MAX_PAYLOAD_BYTES`].
pub fn read_payload<R: Read>(input: R) -> Result<String, Problem> {
    let mut bytes = Vec::new();
    input
        .take(MAX_PAYLOAD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Problem::failed("input_failed", format!("Couldn't read standard input: {e}.")))?;
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(Problem::usage(
            "payload_too_large",
            format!("The payload on standard input is larger than {} KiB.", MAX_PAYLOAD_BYTES / 1024),
        ));
    }
    String::from_utf8(bytes).map_err(|_| Problem::usage("bad_payload", "The payload on standard input is not UTF-8 text."))
}

/// Parses a payload: one JSON object.
pub fn parse_payload(raw: &str) -> Result<Map<String, Value>, Problem> {
    match serde_json::from_str::<Value>(raw.trim()) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(Problem::usage(
            "bad_payload",
            "The payload must be a JSON object, for example '{\"on\":true}'.",
        )),
        Err(e) => Err(Problem::usage(
            "bad_payload",
            format!("The payload is not valid JSON ({e}). For example: '{{\"on\":true}}'."),
        )),
    }
}

/// Parses a time in whole seconds: `off` or `0`, `90s`, `30m`, `1h`, or plain seconds.
pub fn parse_duration_seconds(value: &str) -> Result<u64, String> {
    let text = value.trim().to_ascii_lowercase();
    if text == "off" {
        return Ok(0);
    }
    let split = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    if number.is_empty() {
        return Err(format!("\"{value}\" is not a time. Use off, 90s, 30m, 1h or a number of seconds"));
    }
    let number: u64 = number.parse().map_err(|_| format!("\"{value}\" is too long a time"))?;
    let scale = match unit.trim() {
        "" | "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
        other => return Err(format!("\"{other}\" is not a unit of time. Use s, m or h")),
    };
    number.checked_mul(scale).ok_or_else(|| format!("\"{value}\" is too long a time"))
}

/// The words `wrath set` reads as a fan: a thermostat's fan timer, or a fan's speed.
pub fn is_fan_word(word: &str) -> bool {
    matches!(key(word).as_str(), "fan" | "fan_timer")
}

/// A setting or payload key as the catalog spells it: lowercase, `_` for `-`.
fn key(word: &str) -> String {
    word.trim().to_ascii_lowercase().replace('-', "_")
}

/// The catalog traits a device takes requests on, with the schema it advertises.
fn writable_traits(device: &Device) -> Vec<(&'static TraitSpec, String)> {
    let mut found: Vec<(&'static TraitSpec, String)> = Vec::new();
    for schema in &device.capabilities {
        let Some(spec) = lookup(schema.family()) else { continue };
        let writable = matches!(spec.control, TraitControl::Writable { .. });
        if writable && u32::from(spec.version) == schema.major() && !found.iter().any(|(s, _)| s.name == spec.name) {
            found.push((spec, schema.as_str().to_owned()));
        }
    }
    found
}

fn names(field: &FieldSpec) -> impl Iterator<Item = &'static str> {
    let aliases: &'static [&'static str] = field.aliases;
    std::iter::once(field.canonical).chain(aliases.iter().copied())
}

/// Picks the schema for a payload: the one named, or the only writable schema of the device
/// that takes every key of the payload.
pub fn resolve_schema(
    device: &Device,
    query: &str,
    named: Option<&str>,
    payload: &Map<String, Value>,
) -> Result<String, Problem> {
    if let Some(named) = named {
        return SchemaName::parse(named.trim())
            .map(|schema| schema.as_str().to_owned())
            .map_err(|_| {
                Problem::usage(
                    "bad_schema",
                    format!("\"{named}\" is not a schema name. A schema is a name and a version, such as thermostat@1."),
                )
            });
    }
    let hint = format!(
        "Run `wrath devices schema \"{query}\"` to see what it takes, or name the schema: \
         wrath send \"{query}\" <schema> '<json>'"
    );
    if payload.is_empty() {
        return Err(Problem::usage("bad_payload", format!("The payload names nothing to change. {hint}")));
    }
    let candidates: Vec<String> = writable_traits(device)
        .into_iter()
        .filter(|(spec, _)| {
            payload.keys().all(|k| spec.fields.iter().any(|f| f.writable && names(f).any(|n| n == k)))
        })
        .map(|(_, schema)| schema)
        .collect();
    let keys = payload.keys().cloned().collect::<Vec<_>>().join(", ");
    match candidates.as_slice() {
        [one] => Ok(one.clone()),
        [] => {
            let has: Vec<&str> = device.capabilities.iter().map(SchemaName::as_str).collect();
            let has = if has.is_empty() { "none listed".to_owned() } else { has.join(", ") };
            Err(Problem::usage(
                "unknown_schema",
                format!("No schema of {} takes {keys}. It has: {has}. {hint}", device.name),
            ))
        }
        many => Err(Problem::usage(
            "ambiguous_schema",
            format!(
                "{keys} fits more than one schema of {}: {}. Name one, for example: wrath send \"{query}\" {} '<json>'",
                device.name,
                many.join(", "),
                many[0]
            ),
        )),
    }
}

/// What `wrath set <device> <setting> <value>` sends when the setting is a schema field.
#[derive(Debug, Clone, PartialEq)]
pub enum SetPlan {
    /// The everyday meaning (a fan's speed).
    Everyday,
    /// One field of one schema.
    Field { schema: String, field: &'static str, value: Value },
}

/// Reads a setting against the device's own schemas.
pub fn plan_set(device: &Device, setting: &str, value: &str) -> Result<SetPlan, Problem> {
    let word = key(setting);
    let family = |name: &str| device.capabilities.iter().find(|s| s.family() == name);
    if is_fan_word(&word) {
        let fan = device.kind == DeviceKind::Fan || family("fan").is_some();
        let thermostat = family("thermostat")
            .map(|s| s.as_str().to_owned())
            .or_else(|| (device.kind == DeviceKind::Thermostat).then(|| "thermostat@1".to_owned()));
        match thermostat {
            Some(schema) if device.kind != DeviceKind::Fan => {
                let seconds =
                    parse_duration_seconds(value).map_err(|why| bad_value(&why, &device.name, setting, "30m"))?;
                return Ok(SetPlan::Field { schema, field: "fan_timer_seconds", value: json!(seconds) });
            }
            _ if fan || word == "fan" => return Ok(SetPlan::Everyday),
            _ => {}
        }
    }
    let mut matches: Vec<(String, &'static FieldSpec)> = Vec::new();
    for (spec, schema) in writable_traits(device) {
        if let Some(field) = spec.fields.iter().find(|f| f.writable && names(f).any(|n| n == word)) {
            matches.push((schema, field));
        }
    }
    match matches.as_slice() {
        [(schema, field)] => Ok(SetPlan::Field {
            schema: schema.clone(),
            field: field.canonical,
            value: coerce(field, value).map_err(|why| bad_value(&why, &device.name, setting, example(field)))?,
        }),
        [] => {
            let mut fields: Vec<&str> = writable_traits(device)
                .iter()
                .flat_map(|(spec, _)| spec.fields.iter().filter(|f| f.writable).map(|f| f.canonical))
                .collect();
            fields.dedup();
            let fields = if fields.is_empty() { String::new() } else { format!(" Its fields: {}.", fields.join(", ")) };
            Err(Problem::usage(
                "unknown_setting",
                format!(
                    "\"{setting}\" is not a setting of {}.{fields} Run `wrath devices schema` to see what it takes, \
                     or send JSON with `wrath send`. wrath set --help lists the everyday settings.",
                    device.name
                ),
            ))
        }
        many => Err(Problem::usage(
            "ambiguous_setting",
            format!(
                "\"{setting}\" is a field of more than one schema of {}: {}. Use `wrath send` and name the schema.",
                device.name,
                many.iter().map(|(s, _)| s.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )),
    }
}

fn bad_value(why: &str, device: &str, setting: &str, example: &str) -> Problem {
    Problem::usage("bad_value", format!("{why}. For example: wrath set \"{device}\" {setting} {example}"))
}

fn example(field: &FieldSpec) -> &'static str {
    match field.ty {
        FieldType::Bool => "on",
        FieldType::Enum(options) => options.first().copied().unwrap_or("value"),
        FieldType::Number { .. } if is_seconds(field) => "30m",
        FieldType::Number { .. } => "40",
        FieldType::String => "value",
    }
}

fn is_seconds(field: &FieldSpec) -> bool {
    matches!(field.ty, FieldType::Number { unit: Unit::Seconds, .. })
        || ["_seconds", "_secs", "_s"].iter().any(|end| field.canonical.ends_with(end))
}

/// Reads a value the way the field's type says: a switch word, a number, a time, a choice, a
/// word, or a JSON object or list as typed.
pub fn coerce(field: &FieldSpec, value: &str) -> Result<Value, String> {
    let text = value.trim();
    if text.starts_with(['{', '[']) {
        return serde_json::from_str(text).map_err(|e| format!("\"{value}\" is not valid JSON ({e})"));
    }
    match field.ty {
        FieldType::Bool => match text.to_ascii_lowercase().as_str() {
            "true" | "on" | "yes" | "1" => Ok(json!(true)),
            "false" | "off" | "no" | "0" => Ok(json!(false)),
            _ => Err(format!("{} is on or off, not \"{value}\"", field.canonical)),
        },
        FieldType::Number { .. } if is_seconds(field) => parse_duration_seconds(text).map(|s| json!(s)),
        FieldType::Number { bounds, step, .. } => {
            let number: f64 = text
                .trim_end_matches('%')
                .parse()
                .ok()
                .filter(|n: &f64| n.is_finite())
                .ok_or_else(|| format!("\"{value}\" is not a number"))?;
            if let Some(b) = bounds.filter(|b| number < b.min || number > b.max) {
                return Err(format!("{} is from {} to {}, not {number}", field.canonical, b.min, b.max));
            }
            let whole = number.fract() == 0.0 && number.abs() < 9.0e15;
            match (whole, step == Some(1.0)) {
                (true, _) => Ok(json!(number as i64)),
                (false, true) => Err(format!("{} is a whole number, not {number}", field.canonical)),
                (false, false) => Ok(json!(number)),
            }
        }
        FieldType::Enum(options) => options
            .iter()
            .find(|o| o.eq_ignore_ascii_case(text))
            .map(|o| json!(o))
            .ok_or_else(|| format!("{} is one of {}, not \"{value}\"", field.canonical, options.join(", "))),
        FieldType::String => Ok(json!(text)),
    }
}

/// `wrath set` for a field read from the device's schemas.
pub async fn set_field<W: Write, E: Write>(
    hub: &Hub,
    words: &[String],
    (setting, value): (&str, &str),
    wait: &WaitArgs,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    let (devices, hazards) = hub.inventory().await?;
    let query = words.join(" ");
    let device = everyday::pick_device(find::find_device(&devices, &query), &query, "set")?;
    match plan_set(device, setting, value)? {
        SetPlan::Everyday => {
            let action = everyday::set_action(setting, value, &query)?;
            everyday::run_action(hub, (words, "set"), action, wait, confirm, out, err).await
        }
        SetPlan::Field { schema, field, value } => {
            let name = &device.name;
            let said = match &value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            let plan = Planned {
                payload: Value::Object(Map::from_iter([(field.to_owned(), value)])),
                doing: format!("Setting {name} {field} to {said}"),
                done: format!("{name} {field} is {said}"),
                schema,
                via: None,
            };
            let hazard = hazards.get(&device.id);
            deliver(hub, (device, hazard), plan, wait, confirm, out, err).await
        }
    }
}

/// `wrath send <device> [<schema>] <payload>`. `piped` is standard input when the payload is `-`.
pub async fn send<W: Write, E: Write>(
    hub: &Hub,
    args: &SendArgs,
    piped: Option<String>,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    let raw = match args.payload() {
        "-" => piped.ok_or_else(|| Problem::usage("bad_payload", "Nothing was read from standard input."))?,
        text => text.to_owned(),
    };
    let payload = parse_payload(&raw)?;
    let (devices, hazards) = hub.inventory().await?;
    let device = everyday::pick_device(find::find_device(&devices, &args.device), &args.device, "send")?;
    let schema = resolve_schema(device, &args.device, args.schema(), &payload)?;
    let name = &device.name;
    let plan = Planned {
        payload: Value::Object(payload),
        doing: format!("Sending {schema} to {name}"),
        done: format!("{name} took {schema}"),
        schema,
        via: None,
    };
    if args.dry_run {
        let document = json!({
            "dry_run": true,
            "device": { "id": device.id, "name": device.name, "room": device.room },
            "path": device.path,
            "schema": plan.schema,
            "payload": plan.payload,
        });
        if hub.json {
            return json_out(out, &document);
        }
        let lines = [
            format!("Would send to {name} ({})", device.path),
            format!("Schema: {}", plan.schema),
            format!("Payload: {}", plan.payload),
        ];
        return print(out, &shown(&lines));
    }
    let hazard = hazards.get(&device.id);
    deliver(hub, (device, hazard), plan, &args.wait, confirm, out, err).await
}

/// Confirms, sends and reports one planned request, as the everyday commands do.
async fn deliver<W: Write, E: Write>(
    hub: &Hub,
    (device, hazard): (&Device, Option<&HazardClass>),
    plan: Planned,
    wait: &WaitArgs,
    confirm: &mut Confirm<'_>,
    out: &mut W,
    err: &mut E,
) -> Done {
    if everyday::needs_confirmation(device, hazard) {
        everyday::confirm_change(&plan.doing, wait.yes, confirm, err)?;
    }
    let sent = everyday::submit(hub, device, &plan, everyday::deadline_ms(device, wait), err).await?;
    let result = everyday::outcome(&sent, hub, device, &plan)?;
    if hub.json {
        return json_out(
            out,
            &json!({
                "ok": true,
                "device": { "id": device.id, "name": device.name, "room": device.room },
                "path": device.path,
                "schema": plan.schema,
                "payload": plan.payload,
                "done": plan.done,
                "approval_id": sent.approval.as_ref().map(|a| a.approval_id),
                "result": result,
            }),
        );
    }
    print(out, &shown(&[plan.done]))
}

/// Lines for a terminal, each cleaned of the escapes a hub-supplied name could carry.
fn shown(lines: &[String]) -> String {
    lines.iter().map(|line| sanitize_terminal(line) + "\n").collect()
}

/// `wrath devices schema <device>`.
pub async fn schema<W: Write>(hub: &Hub, words: &[String], out: &mut W) -> Done {
    let devices = hub.devices().await?;
    let query = words.join(" ");
    let device = everyday::pick_device(find::find_device(&devices, &query), &query, "devices schema")?;
    let document = schema_document(device);
    if hub.json {
        return json_out(out, &document);
    }
    print(out, &schema_text(&document))
}

/// A device, every schema it advertises with the catalog's fields when known, and its state.
pub fn schema_document(device: &Device) -> Value {
    let schemas: Vec<Value> = device
        .capabilities
        .iter()
        .map(|schema| match lookup(schema.family()).filter(|s| u32::from(s.version) == schema.major()) {
            Some(spec) => trait_document(schema.as_str(), spec),
            None => json!({ "schema": schema.as_str(), "known": false }),
        })
        .collect();
    json!({
        "id": device.id,
        "name": device.name,
        "path": device.path,
        "kind": device.kind,
        "capabilities": device.capabilities,
        "schemas": schemas,
        "state": device.state,
    })
}

fn trait_document(schema: &str, spec: &TraitSpec) -> Value {
    let fields: Vec<Value> = spec
        .fields
        .iter()
        .map(|f| {
            let mut field = json!({
                "canonical": f.canonical,
                "aliases": f.aliases,
                "type": type_name(f.ty),
                "required": f.required,
                "writable": f.writable,
                "description": f.description,
            });
            match f.ty {
                FieldType::Enum(options) => field["options"] = json!(options),
                FieldType::Number { unit, bounds, .. } => {
                    if unit != Unit::None {
                        field["unit"] = json!(format!("{unit:?}").to_ascii_lowercase());
                    }
                    if let Some(b) = bounds {
                        field["min"] = json!(b.min);
                        field["max"] = json!(b.max);
                    }
                }
                _ => {}
            }
            field
        })
        .collect();
    json!({
        "schema": schema,
        "known": true,
        "description": spec.description,
        "retention": format!("{:?}", spec.retention).to_ascii_lowercase(),
        "writable": matches!(spec.control, TraitControl::Writable { .. }),
        "actuates": matches!(spec.control, TraitControl::Writable { actuates_physical_mechanism: true, .. }),
        "fields": fields,
    })
}

fn type_name(ty: FieldType) -> &'static str {
    match ty {
        FieldType::Bool => "boolean",
        FieldType::Enum(_) => "enum",
        FieldType::Number { step: Some(1.0), .. } => "integer",
        FieldType::Number { .. } => "number",
        FieldType::String => "string",
    }
}

fn schema_text(document: &Value) -> String {
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    let mut lines = vec![format!(
        "{} ({}), {}",
        text(&document["name"]),
        text(&document["path"]),
        text(&document["kind"])
    )];
    for schema in document["schemas"].as_array().into_iter().flatten() {
        let name = text(&schema["schema"]);
        if schema["known"] != true {
            lines.push(format!("{name}: not in this wrath's catalog; wrath send takes any JSON object for it"));
            continue;
        }
        let takes = if schema["writable"] == true { "takes requests" } else { "read only" };
        lines.push(format!("{name}: {}, {takes}", text(&schema["description"])));
        for field in schema["fields"].as_array().into_iter().flatten() {
            let aliases: Vec<String> = field["aliases"].as_array().into_iter().flatten().map(text).collect();
            let also = if aliases.is_empty() { String::new() } else { format!(" (also {})", aliases.join(", ")) };
            let options: Vec<String> = field["options"].as_array().into_iter().flatten().map(text).collect();
            let ty = if options.is_empty() { text(&field["type"]) } else { options.join("|") };
            let writable = if field["writable"] == true { ", writable" } else { "" };
            lines.push(format!("  {}{also}: {ty}{writable}", text(&field["canonical"])));
        }
    }
    match document["state"].as_object().filter(|s| !s.is_empty()) {
        Some(state) => {
            lines.push("State:".to_owned());
            lines.extend(state.iter().map(|(k, v)| format!("  {k}: {}", text(v))));
        }
        None => lines.push("State: nothing reported yet".to_owned()),
    }
    shown(&lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(kind: &str, capabilities: &[&str]) -> Device {
        serde_json::from_value(json!({
            "id": uuid::Uuid::now_v7(),
            "path": "/home/hallway/device",
            "name": "Hallway Device",
            "own_name": "Hallway Device",
            "room": null,
            "integration": "demo",
            "kind": kind,
            "available": true,
            "summary": "On",
            "state": {"mode": "heat"},
            "capabilities": capabilities,
        }))
        .expect("a device")
    }

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().cloned().expect("an object")
    }

    #[test]
    fn durations_read_off_seconds_minutes_and_hours() {
        assert_eq!(parse_duration_seconds("off"), Ok(0));
        assert_eq!(parse_duration_seconds("0"), Ok(0));
        assert_eq!(parse_duration_seconds("30m"), Ok(1800));
        assert_eq!(parse_duration_seconds("1h"), Ok(3600));
        assert_eq!(parse_duration_seconds("90s"), Ok(90));
        assert_eq!(parse_duration_seconds("1800"), Ok(1800));
        for bad in ["-5", "abc", "99999999999999999999", "5y", "", "1.5h", "9999999999999999999h"] {
            assert!(parse_duration_seconds(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn payloads_are_bounded_json_objects() {
        assert!(parse_payload("{\"on\":true}").is_ok());
        for bad in ["[1]", "1", "\"on\"", "not json", "null"] {
            assert_eq!(parse_payload(bad).unwrap_err().code, "bad_payload", "{bad}");
        }
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_PAYLOAD_BYTES));
        assert_eq!(read_payload(big.as_bytes()).unwrap_err().code, "payload_too_large");
        let fits = "x".repeat(MAX_PAYLOAD_BYTES);
        assert_eq!(read_payload(fits.as_bytes()).unwrap().len(), MAX_PAYLOAD_BYTES);
    }

    #[test]
    fn the_schema_is_picked_from_the_payload_keys() {
        let thermostat = device("thermostat", &["connection_status@1", "thermostat@1"]);
        let fan = object(json!({"fan_timer_seconds": 1800}));
        assert_eq!(resolve_schema(&thermostat, "hall", None, &fan).unwrap(), "thermostat@1");
        let alias = object(json!({"fan_timer": 1800}));
        assert_eq!(resolve_schema(&thermostat, "hall", None, &alias).unwrap(), "thermostat@1");

        let switch = device("switch", &["switch@1"]);
        assert_eq!(resolve_schema(&switch, "s", None, &object(json!({"on": true}))).unwrap(), "switch@1");

        let both = device("fan", &["fan@1", "switch@1"]);
        let problem = resolve_schema(&both, "s", None, &object(json!({"on": true}))).unwrap_err();
        assert_eq!(problem.code, "ambiguous_schema");
        assert!(problem.message.contains("fan@1") && problem.message.contains("switch@1"));

        let problem = resolve_schema(&thermostat, "hall", None, &object(json!({"bogus": 1}))).unwrap_err();
        assert_eq!(problem.code, "unknown_schema");
        assert!(problem.message.contains("wrath devices schema \"hall\""));

        let custom = object(json!({"deep": {"list": [1, {"x": null}]}, "n": 2}));
        assert_eq!(resolve_schema(&thermostat, "hall", Some("acme.thing@1"), &custom).unwrap(), "acme.thing@1");
        assert_eq!(resolve_schema(&thermostat, "hall", Some("no version"), &custom).unwrap_err().code, "bad_schema");
    }

    #[test]
    fn fan_is_a_speed_on_a_fan_and_a_timer_on_a_thermostat() {
        assert_eq!(plan_set(&device("fan", &["fan@1"]), "fan", "40").unwrap(), SetPlan::Everyday);
        let thermostat = device("thermostat", &["thermostat@1"]);
        for word in ["fan", "fan_timer", "fan-timer"] {
            assert_eq!(
                plan_set(&thermostat, word, "30m").unwrap(),
                SetPlan::Field { schema: "thermostat@1".into(), field: "fan_timer_seconds", value: json!(1800) }
            );
        }
        assert_eq!(plan_set(&thermostat, "fan", "soon").unwrap_err().code, "bad_value");
    }

    #[test]
    fn set_reads_any_writable_field_by_its_type() {
        let thermostat = device("thermostat", &["thermostat@1"]);
        let field = |setting: &str, value: &str| match plan_set(&thermostat, setting, value).unwrap() {
            SetPlan::Field { field, value, .. } => (field, value),
            SetPlan::Everyday => panic!("a field"),
        };
        assert_eq!(field("eco", "on"), ("eco", json!(true)));
        assert_eq!(field("fan_timer_seconds", "30m"), ("fan_timer_seconds", json!(1800)));
        assert_eq!(field("target-celsius", "21.5"), ("target_celsius", json!(21.5)));
        assert_eq!(field("target_temp", "21"), ("target_celsius", json!(21)));
        assert_eq!(field("mode", "heat"), ("mode", json!("heat")));
        assert_eq!(field("display_units", "Fahrenheit"), ("display_units", json!("fahrenheit")));
        assert_eq!(plan_set(&thermostat, "eco", "maybe").unwrap_err().code, "bad_value");
        let unknown = plan_set(&thermostat, "bogus", "1").unwrap_err();
        assert_eq!(unknown.code, "unknown_setting");
        assert!(unknown.message.contains("fan_timer_seconds") && unknown.message.contains("wrath send"));

        let light = device("light", &["color_temp@1"]);
        assert_eq!(
            plan_set(&light, "mireds", "300").unwrap(),
            SetPlan::Field { schema: "color_temp@1".into(), field: "mireds", value: json!(300) }
        );
        let both = device("fan", &["fan@1", "switch@1"]);
        assert_eq!(plan_set(&both, "on", "on").unwrap_err().code, "ambiguous_setting");
    }

    #[test]
    fn the_schema_page_keeps_custom_schemas() {
        let custom = device("thermostat", &["acme.thing@1", "thermostat@1"]);
        let document = schema_document(&custom);
        let schemas = document["schemas"].as_array().unwrap();
        assert_eq!(schemas[0], json!({"schema": "acme.thing@1", "known": false}));
        assert_eq!(schemas[1]["known"], true);
        assert_eq!(schemas[1]["writable"], true);
        let fan = schemas[1]["fields"].as_array().unwrap().iter().find(|f| f["canonical"] == "fan_timer_seconds").unwrap();
        assert_eq!(fan["aliases"], json!(["fan_timer"]));
        assert_eq!(fan["unit"], "seconds");
        assert_eq!(document["state"]["mode"], "heat");
        let text = schema_text(&document);
        assert!(text.contains("acme.thing@1: not in this wrath's catalog"));
        assert!(text.contains("fan_timer_seconds (also fan_timer): integer, writable"));
        assert!(text.contains("  mode: heat"));
    }
}
