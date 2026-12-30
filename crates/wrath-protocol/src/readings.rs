//! One pure projection of scoped device facts for directory snapshots and live updates.
use std::collections::BTreeMap;

use crate::DeviceKind;
use serde_json::{Map, Value};

/// Summary used whenever nothing is known about a device's state.
pub const NO_DATA: &str = "No data";

/// Summary of a device its integration cannot reach.
pub const NOT_ANSWERING: &str = "Not answering";

/// The parts of a device listing that change on an ordinary state report.
pub struct Reading {
    pub available: bool,
    pub summary: String,
    pub state: Map<String, Value>,
}

/// Project the latest readable payload per schema family, in directory units.
pub fn project(
    kind: DeviceKind,
    retained: Option<&BTreeMap<String, Value>>,
    not_answering_since: Option<i64>,
    stateless_button: bool,
) -> Reading {
    let mut facts = Facts {
        source: Source::Snapshot(retained),
        fields: None,
    };
    render(kind, &mut facts, not_answering_since, stateless_button)
}

/// Keep just the fields used by the device model. Inspect families separately:
/// a higher priority source today can stop reporting a field tomorrow.
pub fn seed(kind: DeviceKind, mut retained: BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    retained.retain(|family, payload| {
        let Some(value) = input(kind, family, payload) else {
            return false;
        };
        *payload = value;
        true
    });
    retained
}

/// Extract a single family's typed projection inputs without copying the
/// rest of an adapter's payload. The hub still computes all command limits.
pub fn input(kind: DeviceKind, family: &str, payload: &Value) -> Option<Value> {
    let mut fields = Map::new();
    let mut facts = Facts {
        source: Source::Report(family, payload),
        fields: Some(&mut fields),
    };
    render(kind, &mut facts, None, false);
    // Repeated advertised bounds do not represent a policy change.
    for key in ["min", "max"] {
        facts.num(family, key);
    }
    (!fields.is_empty()).then_some(Value::Object(fields))
}

fn render(
    kind: DeviceKind,
    facts: &mut Facts<'_>,
    not_answering_since: Option<i64>,
    stateless_button: bool,
) -> Reading {
    let mut projection = Projection::new();
    match kind {
        DeviceKind::Light => project_light(facts, &mut projection),
        DeviceKind::Switch | DeviceKind::Outlet => project_switch(facts, &mut projection),
        DeviceKind::Lock => project_lock(facts, &mut projection),
        DeviceKind::Cover | DeviceKind::GarageDoor | DeviceKind::Blind => project_cover(facts, &mut projection),
        DeviceKind::Thermostat => project_thermostat(facts, &mut projection),
        DeviceKind::Fan => project_fan(facts, &mut projection),
        DeviceKind::MediaPlayer => project_media(facts, &mut projection),
        DeviceKind::Camera => project_camera(facts, &mut projection),
        DeviceKind::Vacuum => project_vacuum(facts, &mut projection),
        DeviceKind::Valve | DeviceKind::Irrigation => project_valve(facts, &mut projection),
        DeviceKind::Alarm => project_alarm(facts, &mut projection),
        DeviceKind::Printer => project_printer(facts, &mut projection),
        DeviceKind::Sensor | DeviceKind::Button | DeviceKind::Energy | DeviceKind::Other => {}
    }
    project_group(facts, &mut projection);
    project_helpers(facts, &mut projection);
    // Sensors lead with their readings; other kinds only add hazards, power and low battery.
    let lead = !stateless_button
        && matches!(kind, DeviceKind::Sensor | DeviceKind::Button | DeviceKind::Energy | DeviceKind::Other);
    project_readings(facts, &mut projection, lead);

    let offline = reports_offline(facts);
    let available = (stateless_button || !facts.is_empty()) && !offline && not_answering_since.is_none();
    // What it said before it stopped answering is not its state now, and nothing it offers can
    // be done until it answers.
    if not_answering_since.is_some() {
        projection.state = Map::new();
    }
    let summary = if not_answering_since.is_some() {
        NOT_ANSWERING.to_owned()
    } else if offline {
        "Offline".to_owned()
    } else if projection.parts.is_empty() {
        // A button has no resting value to retain.
        if stateless_button { "Ready" } else { NO_DATA }.to_owned()
    } else {
        projection.parts.join(", ")
    };
    Reading {
        available,
        summary,
        state: projection.state,
    }
}

/// Read access to one device's retained payloads by schema family.
enum Source<'a> {
    Snapshot(Option<&'a BTreeMap<String, Value>>),
    Report(&'a str, &'a Value),
}

struct Facts<'a> {
    source: Source<'a>,
    fields: Option<&'a mut Map<String, Value>>,
}

impl<'a> Facts<'a> {
    fn payload(&self, family: &str) -> Option<&'a Value> {
        match self.source {
            Source::Snapshot(retained) => retained?.get(family),
            Source::Report(name, value) => (name == family).then_some(value),
        }
    }

    fn get(&self, family: &str) -> Option<&'a Map<String, Value>> {
        self.payload(family)?.as_object()
    }

    fn temperature(&mut self, family: &str, field: crate::traits::FieldSpec) -> Option<f64> {
        let payload = self.payload(family)?;
        let (key, number) = field.read(payload, Value::as_f64)?;
        if let Some(fields) = self.fields.as_mut() {
            fields.insert(key.into(), payload[key].clone());
        }
        Some(number)
    }

    fn read<T>(
        &mut self,
        family: &str,
        key: &str,
        parse: impl FnOnce(&'a Value) -> Option<T>,
    ) -> Option<T> {
        let value = self.get(family)?.get(key)?;
        let parsed = parse(value)?;
        if let Some(fields) = self.fields.as_mut() {
            fields.insert(key.into(), value.clone());
        }
        Some(parsed)
    }

    /// Snapshot and live readers must see the same selected columns, including an empty list.
    fn rows(&mut self, family: &str, key: &str, limit: usize, columns: &[&str]) -> Option<Value> {
        let items = self.get(family)?.get(key)?.as_array()?;
        let rows = items.iter().take(limit).filter_map(Value::as_object).map(|row| {
            let fields = columns.iter().filter_map(|&column| {
                let value = row.get(column)?;
                if value.is_number() || value.is_boolean() || value.is_string() {
                    Some((column.to_owned(), value.clone()))
                } else {
                    None
                }
            });
            Value::Object(fields.collect())
        });
        let value = Value::Array(rows.collect());
        if let Some(fields) = self.fields.as_mut() {
            fields.insert(key.into(), value.clone());
        }
        Some(value)
    }

    fn bool(&mut self, family: &str, key: &str) -> Option<bool> {
        self.read(family, key, Value::as_bool)
    }

    fn num(&mut self, family: &str, key: &str) -> Option<f64> {
        self.read(family, key, Value::as_f64)
    }

    fn int(&mut self, family: &str, key: &str) -> Option<i64> {
        self.read(family, key, Value::as_i64)
    }

    fn str(&mut self, family: &str, key: &str) -> Option<&'a str> {
        self.read(family, key, Value::as_str)
    }

    fn is_empty(&self) -> bool {
        matches!(self.source, Source::Snapshot(retained) if retained.is_none_or(BTreeMap::is_empty))
    }
}

/// A `0..=1` fraction from a value some integrations send as `0..=1` and others as `0..=100`.
fn fraction(raw: f64) -> f64 {
    if raw > 1.0 {
        (raw / 100.0).clamp(0.0, 1.0)
    } else {
        raw.clamp(0.0, 1.0)
    }
}

/// Rounds to two decimals so normalised values serialise cleanly (`0.55`, not `0.5500000001`).
fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn percent_text(fraction: f64) -> String {
    format!("{}%", (fraction * 100.0).round() as i64)
}

/// `21` -> `21`, `21.46` -> `21.5`.
fn number_text(value: f64) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    if rounded.fract() == 0.0 {
        format!("{}", rounded as i64)
    } else {
        format!("{rounded:.1}")
    }
}

/// Format just the directory's temperature component for display. Use the unrounded state
/// value and leave arbitrary helper units, offline messages and other readings intact.
pub fn display_summary(device: &crate::Device, temperature: impl FnOnce(f64) -> String) -> String {
    let fields: &[&str] = match device.kind {
        DeviceKind::Thermostat => &["target_celsius", "current_celsius"],
        DeviceKind::Sensor | DeviceKind::Button | DeviceKind::Energy | DeviceKind::Other => {
            &["temperature_celsius"]
        }
        _ => &[],
    };
    let Some(celsius) = fields.iter().find_map(|key| device.state.get(*key)?.as_f64()) else {
        return device.summary.clone();
    };
    let canonical = format!("{} °C", number_text(celsius));
    let display = temperature(celsius);
    device.summary.split(", ")
        .map(|part| if part == canonical { display.as_str() } else { part })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `armed_home` -> `Armed home`.
fn sentence_word(raw: &str) -> String {
    let spaced = raw.replace(['_', '-'], " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn on_off(on: bool) -> &'static str {
    if on {
        "On"
    } else {
        "Off"
    }
}

/// Builds the normalised state map and the summary parts for one device.
struct Projection {
    state: Map<String, Value>,
    parts: Vec<String>,
}

impl Projection {
    fn new() -> Self {
        Self {
            state: Map::new(),
            parts: Vec::new(),
        }
    }

    fn set(&mut self, key: &str, value: impl Into<Value>) {
        self.state.insert(key.to_owned(), value.into());
    }

    fn part(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !text.is_empty() && !self.parts.contains(&text) {
            self.parts.push(text);
        }
    }
}

/// Switch-like `on` from whichever schema carries it.
fn power_on(facts: &mut Facts<'_>, families: &[&str]) -> Option<bool> {
    families.iter().find_map(|family| facts.bool(family, "on"))
}

fn project_light(facts: &mut Facts<'_>, p: &mut Projection) {
    let on = power_on(facts, &["switch", "light.state"]).or_else(|| group_on(facts, "group.light"));
    let level = facts
        .num("brightness", "level")
        .or_else(|| facts.num("light.state", "brightness"))
        .or_else(|| facts.num("group.light", "brightness"))
        .map(fraction);
    if let Some(on) = on {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(level) = level {
        p.set("brightness", round2(level));
        if on != Some(false) {
            p.part(percent_text(level));
        }
    }
    if let Some(kelvin) = facts.num("color_temp", "kelvin") {
        p.set("color_temp_kelvin", kelvin);
    }
    if let Some(hue) = facts.num("color", "hue") {
        p.set("hue", hue);
    }
    if let Some(saturation) = facts.num("color", "saturation") {
        p.set("saturation", saturation);
    }
}

fn project_switch(facts: &mut Facts<'_>, p: &mut Projection) {
    if let Some(on) = power_on(facts, &["switch", "outlet"]) {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(in_use) = facts.bool("outlet", "in_use") {
        p.set("in_use", in_use);
    }
}

/// Whether a group is on: any member on, once at least one member has reported.
fn group_on(facts: &mut Facts<'_>, family: &str) -> Option<bool> {
    let members = facts.int(family, "member_count")?;
    let unknown = facts.int(family, "unknown_count").unwrap_or(0);
    facts.bool(family, "any_on").filter(|_| members > unknown)
}

/// The group families a helpers group reports under, most specific first.
const GROUP_FAMILIES: &[&str] = &["group.light", "group.switch", "group.binary_sensor"];

/// A group's combined state: on when any member is on, how many are on when they differ, and
/// how many have not reported. A group whose members have all not reported is not "Off".
fn project_group(facts: &mut Facts<'_>, p: &mut Projection) {
    let Some(family) = GROUP_FAMILIES
        .iter()
        .copied()
        .find(|family| facts.get(family).is_some())
    else {
        return;
    };
    // Counts come from the integration: clamp them so a bad report cannot underflow.
    let members = facts.int(family, "member_count").unwrap_or(0).max(0);
    let on_count = facts.int(family, "on_count").unwrap_or(0).clamp(0, members);
    let unknown = facts.int(family, "unknown_count").unwrap_or(0).clamp(0, members);
    let any_on = facts.bool(family, "any_on");
    p.set("member_count", members);
    p.set("on_count", on_count);
    if unknown > 0 {
        p.set("unknown_count", unknown);
    }
    let reported = members.saturating_sub(unknown);
    if family != "group.binary_sensor" && !p.state.contains_key("on") {
        if let Some(on) = any_on.filter(|_| reported > 0) {
            p.set("on", on);
            p.part(on_off(on));
        }
    }
    // A sensor group always says how many are on; a switchable one only when they differ.
    let sensors = family == "group.binary_sensor" && reported > 0;
    if sensors || (on_count > 0 && on_count < members) {
        p.part(format!("{on_count} of {members} on"));
    }
    if unknown > 0 {
        p.part(format!("{unknown} of {members} not reporting"));
    }
}

/// Minutes or seconds left, in words: `8 min`, `45 s`.
fn duration_text(secs: f64) -> String {
    let secs = secs.max(0.0);
    if secs >= 60.0 {
        format!("{} min", (secs / 60.0).ceil() as i64)
    } else {
        format!("{} s", secs.ceil() as i64)
    }
}

/// A value with its unit: `42%`, `22 C`, `2.5`.
fn with_unit(value: f64, unit: Option<&str>) -> String {
    match unit.map(str::trim).filter(|u| !u.is_empty()) {
        Some("%") => format!("{}%", number_text(value)),
        Some(unit) => format!("{} {unit}", number_text(value)),
        None => number_text(value),
    }
}

/// The values that live in the hub: numbers, choices, counters, timers, meters and readings
/// combined from other devices.
fn project_helpers(facts: &mut Facts<'_>, p: &mut Projection) {
    if let Some(value) = facts.num("helper.number", "value") {
        let unit = facts.str("helper.number", "unit");
        p.set("value", value);
        for key in ["min", "max", "step"] {
            if let Some(bound) = facts.num("helper.number", key) {
                p.set(key, bound);
            }
        }
        if let Some(unit) = unit {
            p.set("unit", unit);
        }
        p.part(with_unit(value, unit));
    }
    if let Some(option) = facts.str("helper.select", "option") {
        p.set("option", option);
        if let Some(options) = facts.read("helper.select", "options", Some) {
            p.set("options", options.clone());
        }
        p.part(sentence_word(option));
    }
    if let Some(value) = facts.int("helper.counter", "value") {
        p.set("value", value);
        for key in ["min", "max", "step"] {
            if let Some(bound) = facts.int("helper.counter", key) {
                p.set(key, bound);
            }
        }
        p.part(value.to_string());
    }
    if let Some(phase) = facts.str("helper.timer", "state") {
        let remaining = facts.num("helper.timer", "remaining_secs");
        let duration = facts.num("helper.timer", "duration_secs");
        p.set("timer", phase);
        if let Some(remaining) = remaining {
            p.set("remaining_secs", remaining);
        }
        if let Some(duration) = duration {
            p.set("duration_secs", duration);
        }
        match phase {
            "active" => {
                p.part("Running");
                if let Some(remaining) = remaining {
                    p.part(format!("{} left", duration_text(remaining)));
                }
            }
            "paused" => {
                p.part("Paused");
                if let Some(remaining) = remaining {
                    p.part(format!("{} left", duration_text(remaining)));
                }
            }
            other => {
                p.part(sentence_word(other));
                if let Some(duration) = duration {
                    p.part(duration_text(duration));
                }
            }
        }
    }
    if let Some(total) = facts.num("utility.meter", "total") {
        let unit = facts.str("utility.meter", "unit");
        p.set("total", total);
        if let Some(unit) = unit {
            p.set("unit", unit);
        }
        let cycle = facts.str("utility.meter", "cycle");
        if let Some(cycle) = cycle {
            p.set("cycle", cycle);
        }
        let when = match cycle {
            Some("daily") => " today",
            Some("weekly") => " this week",
            Some("monthly") => " this month",
            _ => "",
        };
        p.part(format!("{}{when}", with_unit(total, unit)));
    }
    if facts.get("derived.aggregate").is_some() {
        let unit = facts.str("derived.aggregate", "unit");
        if let Some(unit) = unit {
            p.set("unit", unit);
        }
        for key in ["mean", "min", "max", "sum"] {
            if let Some(value) = facts.num("derived.aggregate", key) {
                p.set(key, value);
            }
        }
        if let Some(count) = facts.int("derived.aggregate", "count") {
            p.set("count", count);
        }
        match facts.num("derived.aggregate", "mean") {
            Some(mean) if facts.int("derived.aggregate", "count").unwrap_or(0) > 0 => {
                p.part(format!("Average {}", with_unit(mean, unit)));
                if let (Some(min), Some(max)) = (
                    facts.num("derived.aggregate", "min"),
                    facts.num("derived.aggregate", "max"),
                ) {
                    if min != max {
                        p.part(format!(
                            "{} to {}",
                            with_unit(min, unit),
                            with_unit(max, unit)
                        ));
                    }
                }
            }
            _ => p.part("No readings yet"),
        }
    }
}

/// HomeKit lock states: 0 unsecured, 1 secured, 2 jammed, 3 unknown.
fn project_lock(facts: &mut Facts<'_>, p: &mut Projection) {
    let numeric = facts
        .int("lock", "current_state")
        .or_else(|| facts.int("lock", "state"));
    let word = facts.str("lock", "state").map(str::to_ascii_lowercase);
    let jammed = numeric == Some(2) || word.as_deref() == Some("jammed");
    let reported_unknown = numeric == Some(3) || word.as_deref() == Some("unknown");
    if jammed {
        p.set("jammed", true);
        p.part("Jammed");
        return;
    }
    if reported_unknown {
        return;
    }
    // On its way: still where it was (`locked` says so), and said as moving.
    if let Some(moving) = word
        .as_deref()
        .filter(|word| matches!(*word, "locking" | "unlocking"))
    {
        if let Some(locked) = facts.bool("lock", "locked") {
            p.set("locked", locked);
        }
        p.part(sentence_word(moving));
        return;
    }
    let locked = facts.bool("lock", "locked").or(match numeric {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    });
    if let Some(locked) = locked {
        p.set("locked", locked);
        p.part(if locked { "Locked" } else { "Unlocked" });
    } else if let Some(word) = word.as_deref().filter(|w| !w.is_empty()) {
        p.part(sentence_word(word));
    }
}

fn project_cover(facts: &mut Facts<'_>, p: &mut Projection) {
    let family = ["cover", "blind", "door", "window"]
        .into_iter()
        .find(|family| facts.get(family).is_some());
    let Some(family) = family else {
        return;
    };
    let position = facts.num(family, "position").map(|raw| {
        // `cover@1` and `blind@1` are 0..=1; `door@1` and `window@1` are integer percent.
        if family == "cover" || family == "blind" {
            raw.clamp(0.0, 1.0)
        } else {
            (raw / 100.0).clamp(0.0, 1.0)
        }
    });
    let word = facts
        .str(family, "state")
        .map(str::to_ascii_lowercase)
        .filter(|w| !w.is_empty() && w != "unknown");
    if let Some(position) = position {
        p.set("position", round2(position));
    }
    if let Some(obstructed) = facts.bool(family, "obstructed") {
        p.set("obstructed", obstructed);
    }
    match (word.as_deref(), position) {
        (Some(word), _) if word != "stopped" => {
            p.set("state", word);
            p.part(sentence_word(word));
            if let Some(position) = position.filter(|pos| *pos > 0.0 && *pos < 1.0) {
                p.part(percent_text(position));
            }
        }
        (_, Some(position)) => {
            let derived = if position <= 0.0 { "closed" } else { "open" };
            p.set("state", derived);
            p.part(sentence_word(derived));
            if position > 0.0 && position < 1.0 {
                p.part(percent_text(position));
            }
        }
        (Some(word), None) => {
            p.set("state", word);
            p.part(sentence_word(word));
        }
        (None, None) => {}
    }
    if facts.bool(family, "obstructed") == Some(true) {
        p.part("Obstructed");
    }
}

/// HomeKit heating/cooling modes: 0 off, 1 heat, 2 cool, 3 auto.
fn hap_mode(value: i64) -> Option<&'static str> {
    match value {
        0 => Some("off"),
        1 => Some("heat"),
        2 => Some("cool"),
        3 => Some("auto"),
        _ => None,
    }
}

fn project_thermostat(facts: &mut Facts<'_>, p: &mut Projection) {
    let family = ["thermostat", "heater_cooler", "climate.state"]
        .into_iter()
        .find(|family| facts.get(family).is_some());
    use crate::traits::thermostat_fields as thermostat;
    let target = family.and_then(|f| facts.temperature(f, thermostat::TARGET));
    let current = family
        .and_then(|f| facts.temperature(f, thermostat::CURRENT))
        .or_else(|| facts.num("temperature", "celsius"));
    if let Some(f) = family {
        for field in [thermostat::HEAT, thermostat::COOL] {
            if let Some(value) = facts.temperature(f, field) {
                p.set(field.canonical, value);
            }
        }
    }
    let mode = family.and_then(|f| {
        facts
            .str(f, "mode")
            .map(str::to_ascii_lowercase)
            .or_else(|| {
                facts
                    .int(f, "target_mode")
                    .and_then(hap_mode)
                    .map(str::to_owned)
            })
    });
    if let Some(mode) = mode.as_deref() {
        p.set("mode", mode);
        p.part(sentence_word(mode));
    }
    if let Some(action) = family.and_then(|f| facts.str(f, "hvac_action")) {
        p.set("action", action);
    }
    if let Some(f) = family {
        if let Some(eco) = facts.bool(f, thermostat::ECO) {
            p.set(thermostat::ECO, eco);
        }
        if let Some(units) = facts.str(f, thermostat::DISPLAY_UNITS) {
            p.set(thermostat::DISPLAY_UNITS, units.to_ascii_lowercase());
        }
        if let Some(fan) = facts.str(f, "fan_timer_mode") {
            p.set("fan_timer_mode", fan.to_ascii_lowercase());
        }
        if let Some(seconds) = facts.num(f, thermostat::FAN_TIMER_SECONDS).filter(|s| *s >= 0.0) {
            // Whole seconds stay integers so scripts can compare them exactly.
            if seconds.fract() == 0.0 && seconds <= u64::MAX as f64 {
                p.set(thermostat::FAN_TIMER_SECONDS, seconds as u64);
            } else {
                p.set(thermostat::FAN_TIMER_SECONDS, seconds);
            }
        }
    }
    if let Some(target) = target {
        p.set("target_celsius", target);
        if mode.as_deref() != Some("off") {
            p.part(format!("{} °C", number_text(target)));
        }
    }
    if let Some(current) = current {
        p.set("current_celsius", current);
        if target.is_none() {
            p.part(format!("{} °C", number_text(current)));
        }
    }
}

fn project_fan(facts: &mut Facts<'_>, p: &mut Projection) {
    let family = ["fan", "air_purifier"]
        .into_iter()
        .find(|family| facts.get(family).is_some());
    let on = family
        .and_then(|f| facts.bool(f, "on"))
        .or_else(|| facts.bool("switch", "on"));
    if let Some(on) = on {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(speed) = family.and_then(|f| facts.num(f, "speed")).map(fraction) {
        p.set("speed", round2(speed));
        if on != Some(false) {
            p.part(percent_text(speed));
        }
    }
}

fn project_media(facts: &mut Facts<'_>, p: &mut Projection) {
    if let Some(word) = facts
        .str("media_player", "state")
        .map(str::to_ascii_lowercase)
        .filter(|w| !w.is_empty() && w != "unknown")
    {
        p.set("state", word.as_str());
        p.part(sentence_word(&word));
    } else if let Some(on) = facts.bool("tv", "on") {
        p.set("on", on);
        p.part(on_off(on));
    }
    if let Some(volume) = facts.num("media_player", "volume").map(fraction) {
        p.set("volume", round2(volume));
    }
    if let Some(muted) = facts.bool("media_player", "muted") {
        p.set("muted", muted);
        if muted {
            p.part("Muted");
        }
    }
    if let Some(title) = facts.str("media_player", "title").filter(|t| !t.is_empty()) {
        p.set("title", title);
        p.part(title);
    }
    if let Some(artist) = facts
        .str("media_player", "artist")
        .filter(|a| !a.is_empty())
    {
        p.set("artist", artist);
    }
}

fn project_camera(facts: &mut Facts<'_>, p: &mut Projection) {
    if let Some(online) = facts.bool("camera.status", "online") {
        p.set("online", online);
        p.part(if online { "Online" } else { "Offline" });
    }
    let motion = facts
        .bool("camera.status", "motion_detected")
        .or_else(|| facts.bool("motion", "detected"));
    if let Some(motion) = motion {
        p.set("motion", motion);
        if motion {
            p.part("Motion");
        }
    }
}

fn project_vacuum(facts: &mut Facts<'_>, p: &mut Projection) {
    if let Some(word) = facts.str("vacuum", "state").filter(|w| !w.is_empty()) {
        p.set("state", word);
        p.part(sentence_word(word));
    }
    if let Some(error) = facts.str("vacuum", "error_code").filter(|e| !e.is_empty()) {
        p.set("error_code", error);
    }
}

fn project_valve(facts: &mut Facts<'_>, p: &mut Projection) {
    let active = facts
        .bool("valve", "active")
        .or_else(|| facts.bool("valve", "on"));
    if let Some(active) = active {
        p.set("active", active);
        p.part(if active { "Running" } else { "Off" });
    }
    if let Some(in_use) = facts.bool("valve", "in_use") {
        p.set("in_use", in_use);
    }
    if let Some(remaining) = facts.int("valve", "remaining_duration_secs") {
        p.set("remaining_secs", remaining);
        if active == Some(true) && remaining > 0 {
            p.part(format!("{} min left", (remaining + 59) / 60));
        }
    }
}

fn project_alarm(facts: &mut Facts<'_>, p: &mut Projection) {
    let Some(word) = facts
        .str("security_system", "state")
        .map(str::to_ascii_lowercase)
        .filter(|w| !w.is_empty() && w != "unknown")
    else {
        return;
    };
    let word = if word == "alarm" {
        "triggered".to_owned()
    } else {
        word
    };
    p.set("state", word.as_str());
    let text = match word.as_str() {
        "disarmed" => "Disarmed".to_owned(),
        "triggered" => "Triggered".to_owned(),
        armed if armed.starts_with("armed_") => {
            format!("Armed {}", armed["armed_".len()..].replace(['_', '-'], " "))
        }
        other => sentence_word(other),
    };
    p.part(text);
    if let Some(target) = facts.str("security_system", "target_state") {
        p.set("target_state", target);
    }
    if let Some(alarm_type) = facts.str("security_system", "alarm_type") {
        p.set("alarm_type", alarm_type);
    }
}

fn project_printer(facts: &mut Facts<'_>, p: &mut Projection) {
    if let Some(word) = facts.str("printer3d", "state").filter(|w| !w.is_empty()) {
        p.set("state", word);
        p.part(sentence_word(word));
    }
    // The printer schema is always percent, including the first 1% of a job.
    if let Some(percent) = facts.num("printer3d", "progress_percent") {
        let progress = (percent / 100.0).clamp(0.0, 1.0);
        p.set("progress", round2(progress));
        if progress > 0.0 && progress < 1.0 {
            p.part(percent_text(progress));
        }
    }
    for key in [
        "remaining_minutes", "layer", "total_layers", "speed_percent",
        "part_fan_percent", "aux_fan_percent", "chamber_fan_percent", "heatbreak_fan_percent",
    ] {
        if let Some(value) = facts.int("printer3d", key) {
            p.set(key, value);
        }
    }
    for key in ["nozzle_target_celsius", "bed_target_celsius", "nozzle_diameter_mm"] {
        if let Some(value) = facts.num("printer3d", key) {
            p.set(key, value);
        }
    }
    for key in ["speed", "nozzle_type"] {
        if let Some(value) = facts.str("printer3d", key) {
            p.set(key, value);
        }
    }
    for key in ["sd_card_present", "timelapse_enabled", "has_print_error"] {
        if let Some(value) = facts.bool("printer3d", key) {
            p.set(key, value);
        }
    }
    if let Some(trays) = facts.rows("printer3d", "ams", 16, &[
        "unit", "slot", "filament", "color", "remaining_percent", "low", "active",
    ]) {
        p.set("ams", trays);
    }
    if let Some(errors) = facts.rows("printer3d", "hms_errors", 32, &["attr", "code"]) {
        p.set("hms_errors", errors);
    }
}

/// Readings any device may carry. Hazards come first so a firing alarm leads the summary.
fn project_readings(facts: &mut Facts<'_>, p: &mut Projection, lead: bool) {
    let hazards = [("smoke", "Smoke"), ("co", "CO"), ("leak", "Leak")];
    let mut any_hazard_known = false;
    let mut detected_any = false;
    for (family, label) in hazards {
        if let Some(detected) = facts.bool(family, "detected") {
            any_hazard_known = true;
            p.set(family, detected);
            if detected {
                detected_any = true;
                p.part(format!("{label} detected"));
            }
        }
    }
    if any_hazard_known {
        p.set("detected", detected_any);
        if !detected_any && lead {
            p.part("Clear");
        }
    }
    if let Some(level) = facts.num("co", "level") {
        p.set("co_ppm", level);
    }
    if let Some(motion) = facts.bool("motion", "detected") {
        p.set("motion", motion);
        if lead {
            p.part(if motion { "Motion" } else { "No motion" });
        }
    }
    let open = facts.bool("contact", "open").or_else(|| {
        facts
            .bool("contact", "contact")
            .map(|in_contact| !in_contact)
    });
    if let Some(open) = open {
        p.set("open", open);
        if lead {
            p.part(if open { "Open" } else { "Closed" });
        }
    }
    if let Some(occupied) = facts.bool("occupancy", "occupied") {
        p.set("occupied", occupied);
        if lead {
            p.part(if occupied { "Occupied" } else { "Clear" });
        }
    }
    if let Some(word) = facts.str("presence", "state").filter(|w| !w.is_empty()) {
        p.set("presence", word);
        if lead {
            p.part(sentence_word(word));
        }
    }
    let temperature = facts
        .num("temperature", "celsius")
        .or_else(|| facts.num("weather", "temperature_c"))
        .or_else(|| facts.num("weather", "temperature_celsius"));
    if let Some(celsius) = temperature {
        p.set("temperature_celsius", celsius);
        if lead {
            p.part(format!("{} °C", number_text(celsius)));
        }
    }
    let humidity = facts
        .num("humidity", "percent")
        .or_else(|| facts.num("weather", "humidity_pct"))
        .or_else(|| facts.num("weather", "humidity_percent"));
    if let Some(percent) = humidity {
        p.set("humidity_percent", percent);
        if lead {
            p.part(format!("{}%", number_text(percent)));
        }
    }
    if let Some(condition) = facts.str("weather", "condition").filter(|c| !c.is_empty()) {
        p.set("condition", condition);
        if lead {
            p.part(sentence_word(condition));
        }
    }
    if let Some(above) = facts.bool("sun", "above_horizon") {
        p.set("above_horizon", above);
        if lead {
            p.part(if above {
                "Above the horizon"
            } else {
                "Below the horizon"
            });
        }
        if let Some(elevation) = facts.num("sun", "elevation") {
            let degrees = elevation.round();
            p.set("elevation_degrees", degrees);
            if lead {
                p.part(format!("{}°", number_text(degrees)));
            }
        }
        // A polar day or night: the sun neither sets nor rises in the next day.
        let today = match facts.str("sun", "today") {
            Some("no_sunset") => Some("no sunset today"),
            Some("no_sunrise") => Some("no sunrise today"),
            _ => None,
        };
        if let Some(today) = today {
            p.set("today", sentence_word(today));
            if lead {
                p.part(today.to_owned());
            }
        }
    }
    if let Some(lux) = facts.num("illuminance", "lux") {
        p.set("illuminance_lux", lux);
        if lead {
            p.part(format!("{} lx", number_text(lux)));
        }
    }
    if let Some(level) = facts.num("co2", "level") {
        p.set("co2_ppm", level);
        if lead {
            p.part(format!("{} ppm CO₂", number_text(level)));
        }
    }
    if let Some(quality) = facts
        .str("air_quality", "quality")
        .filter(|q| !q.is_empty())
    {
        p.set("air_quality", quality);
        if lead {
            p.part(format!("Air {}", quality.to_ascii_lowercase()));
        }
    }
    let watts = facts
        .num("power", "watts")
        .or_else(|| facts.num("energy", "power_watts"));
    if let Some(watts) = watts {
        p.set("power_watts", watts);
        if lead || p.state.contains_key("on") {
            p.part(format!("{} W", number_text(watts)));
        }
    }
    let kwh = facts
        .num("energy", "kwh")
        .or_else(|| facts.num("energy", "energy_kwh"));
    if let Some(kwh) = kwh {
        p.set("energy_kwh", kwh);
        if lead {
            p.part(format!("{} kWh", number_text(kwh)));
        }
    }
    project_energy(facts, p, lead);
    project_adaptive_lighting(facts, p, lead);
    project_thread_router(facts, p, lead);
    project_router_stats(facts, p, lead);
    project_ipp_printer(facts, p, lead);
    project_solar_forecast(facts, p, lead);
    project_carbon_intensity(facts, p, lead);
    // Only typed, bounded radio readings become part of the home view.
    for (field, min, max) in [("lqi", 0, 255), ("rssi_dbm", -127, 20)] {
        if let Some(value) = ["link_quality", "signal", "battery"]
            .into_iter()
            .find_map(|family| facts.int(family, field))
            .filter(|n| (min..=max).contains(n))
        {
            p.set(field, value);
        }
    }
    if let Some(level) = facts.num("battery", "level") {
        p.set("battery_percent", level.round());
        let low = facts.bool("battery", "low") == Some(true);
        if low {
            p.set("battery_low", true);
        }
        if lead || low {
            p.part(format!("Battery {}%", level.round() as i64));
        }
    }
    if let Some(charging) = facts.bool("battery", "charging") {
        p.set("battery_charging", charging);
    }
}

fn project_adaptive_lighting(facts: &mut Facts<'_>, p: &mut Projection, lead: bool) {
    let family = "adaptive_lighting.zone";
    if facts.get(family).is_none() {
        return;
    }
    let enabled = facts.bool(family, "enabled");
    let sleep = facts.bool(family, "sleep_mode");
    if let Some(enabled) = enabled {
        p.set("enabled", enabled);
    }
    if let Some(sleep) = sleep {
        p.set("sleep_mode", sleep);
    }
    let mut integer = |key: &str| {
        let value = facts.int(family, key)?;
        p.set(key, value);
        Some(value)
    };
    let kelvin = integer("target_kelvin");
    let active = integer("active_lights");
    let total = integer("light_count");
    integer("overridden_lights");
    if !lead {
        return;
    }
    match (enabled, sleep, kelvin) {
        (Some(false), _, _) => p.part("Paused"),
        (_, Some(true), Some(k)) => p.part(format!("Sleep {k} K")),
        (_, Some(true), None) => p.part("Sleep"),
        (_, _, Some(k)) => p.part(format!("{k} K")),
        (Some(true), _, None) => p.part("Enabled"),
        _ => {}
    }
    if enabled == Some(true) && sleep != Some(true) {
        if let Some((on, count)) = active.zip(total).filter(|&(on, count)| on > 0 && on <= count) {
            p.part(format!("{on}/{count} active"));
        }
    }
}

/// Keep only the scalar display inputs. Per-source totals can be large and
/// contain paths outside the viewer's scope.
fn project_energy(facts: &mut Facts<'_>, p: &mut Projection, lead: bool) {
    for family in ["energy.summary", "energy_daily", "energy_price"] {
        let Some(payload) = facts.get(family) else { continue };
        let (numbers, strings): (&[&str], &[&str]) = match family {
            "energy.summary" => (&[
                "grid_import_kwh", "grid_export_kwh", "solar_kwh", "net_cost",
                "current_import_price_per_kwh", "current_export_price_per_kwh",
            ], &["currency"]),
            "energy_daily" => (&[
                "solar_kwh", "consumption_kwh", "grid_import_kwh", "grid_export_kwh",
                "self_consumed_kwh", "battery_charge_kwh", "battery_discharge_kwh",
            ], &["date"]),
            _ => (&["import_price_per_kwh", "export_price_per_kwh"], &["currency", "start", "end"]),
        };
        if family == "energy_daily" {
            if let Some(complete) = facts.bool(family, "complete") {
                p.set("complete", complete);
            }
        }
        for key in numbers {
            if let Some(value) = facts.num(family, key) {
                p.set(key, value);
            }
        }
        for key in strings {
            if let Some(value) = facts.str(family, key) {
                p.set(key, value);
            }
        }
        if lead {
            if let Some(text) = wrath_routines::payload::energy_reading(family, payload) {
                p.part(text);
            }
        }
    }
}

fn project_thread_router(facts: &mut Facts<'_>, p: &mut Projection, lead: bool) {
    let family = "thread.router";
    if facts.get(family).is_none() {
        return;
    }
    let state = facts.str(family, "state").filter(|w| !w.is_empty());
    if let Some(word) = state {
        p.set("state", word);
    }
    for key in ["network_name", "ext_pan_id", "pan_id", "rloc16", "border_agent_id", "version"] {
        if let Some(value) = facts.str(family, key) {
            p.set(key, value);
        }
    }
    let channel = facts.int(family, "channel").filter(|n| (11..=26).contains(n));
    if let Some(ch) = channel {
        p.set("channel", ch);
    }
    let router_count = facts.int(family, "router_count").filter(|n| (0..=64).contains(n));
    if let Some(count) = router_count {
        p.set("router_count", count);
    }
    if let Some(partition) = facts.int(family, "partition_id").filter(|&n| n >= 0) {
        p.set("partition_id", partition);
    }
    if !lead {
        return;
    }
    if let Some(word) = state {
        p.part(sentence_word(word));
    }
    if let Some(ch) = channel {
        p.part(format!("ch {ch}"));
    } else if let Some(count) = router_count.filter(|&n| n > 0) {
        let noun = if count == 1 { "router" } else { "routers" };
        p.part(format!("{count} {noun}"));
    }
}

fn project_router_stats(facts: &mut Facts<'_>, p: &mut Projection, lead: bool) {
    let family = "router.stats";
    if facts.get(family).is_none() {
        return;
    }
    let status = facts.str(family, "connection_status").filter(|w| !w.is_empty());
    if let Some(word) = status {
        p.set("connection_status", word);
    }
    let connected = facts.bool(family, "connected");
    if let Some(flag) = connected {
        p.set("connected", flag);
    }
    for key in ["last_error", "external_ip", "wan_access_type", "physical_link_status"] {
        if let Some(value) = facts.str(family, key) {
            p.set(key, value);
        }
    }
    for key in [
        "uptime_secs", "max_downstream_bps", "max_upstream_bps",
        "rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
    ] {
        if let Some(value) = facts.int(family, key).filter(|&n| n >= 0) {
            p.set(key, value);
        }
    }
    let rx_rate = facts.num(family, "rx_bytes_per_sec").filter(|v| v.is_finite() && *v >= 0.0);
    if let Some(rate) = rx_rate {
        p.set("rx_bytes_per_sec", rate);
    }
    if let Some(rate) = facts.num(family, "tx_bytes_per_sec").filter(|v| v.is_finite() && *v >= 0.0) {
        p.set("tx_bytes_per_sec", rate);
    }
    if !lead {
        return;
    }
    match (connected, status) {
        (Some(true), _) => p.part("Connected"),
        (Some(false), _) => p.part("Disconnected"),
        (None, Some(word)) => p.part(sentence_word(word)),
        (None, None) => {}
    }
    if connected != Some(false) {
        if let Some(rx) = rx_rate.filter(|&v| v > 0.0) {
            let bps = rx * 8.0;
            if bps >= 1_000_000.0 {
                p.part(format!("{} Mbps down", number_text(bps / 1_000_000.0)));
            } else if bps >= 1_000.0 {
                p.part(format!("{} Kbps down", number_text(bps / 1_000.0)));
            }
        }
    }
}

fn project_ipp_printer(facts: &mut Facts<'_>, p: &mut Projection, lead: bool) {
    let family = "printer";
    if facts.get(family).is_none() {
        return;
    }
    let state = facts.str(family, "state").filter(|w| !w.is_empty());
    if let Some(word) = state {
        p.set("state", word);
    }
    for key in ["printer_name", "make_and_model"] {
        if let Some(value) = facts.str(family, key) {
            p.set(key, value);
        }
    }
    if let Some(uptime) = facts.int(family, "uptime_secs").filter(|&n| n >= 0) {
        p.set("uptime_secs", uptime);
    }
    let queued = facts.int(family, "queued_jobs").filter(|&n| n >= 0);
    if let Some(count) = queued {
        p.set("queued_jobs", count);
    }
    if let Some(reasons) = facts.read(family, "state_reasons", |v| {
        let items = v.as_array()?;
        Some(Value::Array(
            items.iter().filter_map(Value::as_str).take(16).map(Value::from).collect(),
        ))
    }) {
        p.set("state_reasons", reasons);
    }
    let markers = facts.rows(
        family,
        "markers",
        16,
        &["name", "level_percent", "level_status", "type", "color"],
    );
    if let Some(list) = &markers {
        p.set("markers", list.clone());
    }
    if !lead {
        return;
    }
    if let Some(word) = state {
        p.part(sentence_word(word));
    }
    if let Some(count) = queued.filter(|&n| n > 0) {
        p.part(format!("{count} queued"));
    } else if state != Some("stopped") {
        let lowest = markers
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|row| {
                let name = row.get("name")?.as_str()?.trim();
                if name.is_empty() {
                    return None;
                }
                let level = row.get("level_percent")?.as_i64()?;
                (0..=100).contains(&level).then_some((name, level))
            })
            .min_by_key(|&(_, level)| level);
        if let Some((name, level)) = lowest {
            p.part(format!("{name} {level}%"));
        }
    }
}

/// The same ceilings the forecast integration applies: 40 MW from one site, and 1 GWh,
/// which covers a full day at that output.
const MAX_FORECAST_WATTS: f64 = 40_000_000.0;
const MAX_FORECAST_KWH_PER_DAY: f64 = 1_000_000.0;
/// Several times the carbon intensity of a grid run entirely on coal.
const MAX_CARBON_G_PER_KWH: f64 = 5_000.0;

/// Copy one finite number from 0 to `max` into the state.
fn bounded_num(facts: &mut Facts<'_>, p: &mut Projection, family: &str, key: &str, max: f64) -> Option<f64> {
    let value = facts.read(family, key, |v| v.as_f64().filter(|v| (0.0..=max).contains(v)))?;
    p.set(key, value);
    Some(value)
}

/// Expected output keeps its own state keys, so it never reads as measured `power_watts`.
fn project_solar_forecast(facts: &mut Facts<'_>, p: &mut Projection, lead: bool) {
    let family = "solar.forecast";
    if facts.get(family).is_none() {
        return;
    }
    for key in ["date", "peak_at", "updated_at"] {
        if let Some(value) = facts.str(family, key) {
            p.set(key, value);
        }
    }
    let (watts, kwh) = (MAX_FORECAST_WATTS, MAX_FORECAST_KWH_PER_DAY);
    let mut num = |key: &str, max: f64| bounded_num(facts, p, family, key, max);
    let now = num("power_w", watts);
    let today = num("today_kwh", kwh);
    let tomorrow = num("tomorrow_kwh", kwh);
    num("remaining_today_kwh", kwh);
    num("peak_w", watts);
    if !lead {
        return;
    }
    if let Some(watts) = now {
        p.part(format!("{} W expected", number_text(watts)));
    }
    if let Some(kwh) = today {
        p.part(format!("{} kWh today", number_text(kwh)));
    }
    if let Some(kwh) = tomorrow {
        p.part(format!("{} kWh tomorrow", number_text(kwh)));
    }
}

fn project_carbon_intensity(facts: &mut Facts<'_>, p: &mut Projection, lead: bool) {
    let family = "carbon.intensity";
    if facts.get(family).is_none() {
        return;
    }
    for key in ["zone", "updated_at"] {
        if let Some(value) = facts.str(family, key) {
            p.set(key, value);
        }
    }
    if let Some(estimated) = facts.bool(family, "is_estimated") {
        p.set("is_estimated", estimated);
    }
    let grams = bounded_num(facts, p, family, "carbon_intensity_g_per_kwh", MAX_CARBON_G_PER_KWH);
    let renewable = bounded_num(facts, p, family, "renewable_percent", 100.0);
    let fossil_free = bounded_num(facts, p, family, "fossil_free_percent", 100.0);
    if !lead {
        return;
    }
    if let Some(grams) = grams {
        p.part(format!("{} gCO2/kWh", number_text(grams)));
    }
    if let Some(share) = renewable {
        p.part(format!("{}% renewable", number_text(share)));
    } else if let Some(share) = fossil_free {
        p.part(format!("{}% fossil-free", number_text(share)));
    }
}
/// Whether the device itself says it is unreachable.
fn reports_offline(facts: &mut Facts<'_>) -> bool {
    // Read every field without short-circuiting so `input` captures both keys.
    let camera_offline = facts.bool("camera.status", "online") == Some(false);
    let status_offline = facts
        .str("availability", "status")
        .is_some_and(|status| ["down", "offline", "stale"].iter().any(|s| status.eq_ignore_ascii_case(s)));
    let flag_offline = facts.bool("availability", "available") == Some(false);
    camera_offline || status_offline || flag_offline
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn printer_snapshot_and_live_seed_keep_readings_without_private_metadata() {
        let kind = DeviceKind::Printer;
        let report = json!({
            "state":"printing","progress_percent":1,"remaining_minutes":25,"layer":3,"total_layers":200,
            "speed":"standard","speed_percent":100,"part_fan_percent":47,"bed_target_celsius":60,
            "nozzle_diameter_mm":0.4,"sd_card_present":false,"has_print_error":false,
            "ams":[{"unit":1,"slot":2,"filament":"PLA","active":true,"tag_uid":"private"}],
            "hms_errors":[],"file":"private"
        });
        let raw = BTreeMap::from([("printer3d".into(), report)]);
        let retained = seed(kind, raw.clone());
        assert!(!retained["printer3d"].to_string().contains("private"));
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.state, project(kind, Some(&raw), None, false).state);
        assert_eq!(reading.summary, "Printing, 1%");
        assert_eq!(Value::Object(reading.state), json!({
            "state":"printing","progress":0.01,"remaining_minutes":25,"layer":3,"total_layers":200,
            "speed":"standard","speed_percent":100,"part_fan_percent":47,"bed_target_celsius":60.0,
            "nozzle_diameter_mm":0.4,"sd_card_present":false,"has_print_error":false,
            "ams":[{"unit":1,"slot":2,"filament":"PLA","active":true}],
            "hms_errors":[]
        }));
    }

    #[test]
    fn thermostat_preserves_observed_keys_and_projects_canonical_setpoints() {
        let kind = DeviceKind::Thermostat;
        let retained = seed(kind, BTreeMap::from([("thermostat".into(), json!({
            "target_celsius":22.0,"target_temp":15.0,"current_temp":21.0,
            "heat_celsius":18.5,"cooling_threshold_celsius":25.0
        }))]));
        assert!(retained["thermostat"].get("target_temp").is_none());
        assert_eq!(retained["thermostat"]["current_temp"], 21.0);
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.state["target_celsius"], 22.0);
        assert_eq!(reading.state["heat_setpoint_celsius"], 18.5);
        assert_eq!(reading.state["cool_setpoint_celsius"], 25.0);
    }

    #[test]
    fn thermostat_projects_fan_timer_only_when_reported() {
        let kind = DeviceKind::Thermostat;
        let retained = seed(kind, BTreeMap::from([("thermostat".into(), json!({
            "mode":"heat","target_celsius":21.0,"fan_timer_mode":"on","fan_timer_seconds":1800
        }))]));
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.state["fan_timer_mode"], "on");
        assert_eq!(reading.state["fan_timer_seconds"], 1800);
        assert_eq!(reading.summary, "Heat, 21 °C");

        let retained = seed(kind, BTreeMap::from([("thermostat".into(), json!({
            "mode":"heat","target_celsius":21.0
        }))]));
        let reading = project(kind, Some(&retained), None, false);
        assert!(reading.state.get("fan_timer_mode").is_none());
        assert!(reading.state.get("fan_timer_seconds").is_none());
    }

    #[test]
    fn thermostat_projects_eco_and_display_units_only_when_reported() {
        let kind = DeviceKind::Thermostat;
        let retained = seed(kind, BTreeMap::from([("thermostat".into(), json!({
            "mode":"heat","target_celsius":21.0,"eco":true,"display_units":"Fahrenheit"
        }))]));
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.state["eco"], true);
        assert_eq!(reading.state["display_units"], "fahrenheit");
        assert_eq!(reading.summary, "Heat, 21 °C");

        let retained = seed(kind, BTreeMap::from([("thermostat".into(), json!({
            "mode":"heat","target_celsius":21.0
        }))]));
        let reading = project(kind, Some(&retained), None, false);
        assert!(reading.state.get("eco").is_none());
        assert!(reading.state.get("display_units").is_none());
        assert_eq!(reading.summary, "Heat, 21 °C");
    }

    #[test]
    fn battery_charging_is_projected_only_when_reported() {
        let kind = DeviceKind::Sensor;
        let with = |battery: Value| {
            let retained = seed(kind, BTreeMap::from([("battery".into(), battery)]));
            project(kind, Some(&retained), None, false)
        };
        let charging = with(json!({"level": 80, "charging": true}));
        let plain = with(json!({"level": 80}));
        assert_eq!(charging.state["battery_charging"], true);
        assert_eq!(charging.state["battery_percent"], 80.0);
        assert!(plain.state.get("battery_charging").is_none());
        assert_eq!(charging.summary, plain.summary);
        assert_eq!(with(json!({"level": 80, "charging": false})).state["battery_charging"], false);
    }

    #[test]
    fn energy_device_seeds_only_display_fields_and_preserves_price_intervals() {
        let kind = DeviceKind::Sensor;
        let price = json!({
            "start": "2026-01-01T10:00:00Z", "end": "2026-01-01T11:00:00Z",
            "currency": "SEK", "import_price_per_kwh": 2.963, "export_price_per_kwh": -0.25
        });
        let retained = seed(kind, BTreeMap::from([("energy_price".into(), price.clone())]));
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.summary, "2.96 SEK/kWh");
        assert_eq!(Value::Object(reading.state), price);

        let summary = json!({
            "grid_import_kwh": 1.24, "solar_kwh": 4.04, "grid_export_kwh": 0.5,
            "currency": "SEK", "net_cost": 0.0, "current_import_price_per_kwh": 0.0,
            "current_export_price_per_kwh": 0.0, "sources": {"meter": {}}
        });
        let retained = seed(kind, BTreeMap::from([("energy.summary".into(), summary)]));
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.summary, "Today 1.2 kWh bought, 4.0 kWh produced, 0.5 kWh sold");
        assert_eq!(reading.state["current_export_price_per_kwh"], 0.0);
        assert!(retained["energy.summary"].get("sources").is_none());
    }

    #[test]
    fn group_counts_from_a_bad_report_are_clamped() {
        let group = |counts: Value| BTreeMap::from([("group.switch".to_string(), counts)]);
        let wild = group(json!({"member_count": 2, "on_count": 1, "unknown_count": i64::MIN, "any_on": true}));
        let reading = project(DeviceKind::Other, Some(&wild), None, false);
        assert_eq!(reading.state["member_count"], 2);
        assert!(reading.state.get("unknown_count").is_none());

        let over = group(json!({"member_count": 2, "on_count": 0, "unknown_count": 5}));
        let reading = project(DeviceKind::Other, Some(&over), None, false);
        assert_eq!(reading.state["unknown_count"], 2);
        assert!(reading.summary.contains("2 of 2 not reporting"));

        let negative = group(json!({"member_count": -3, "unknown_count": i64::MAX}));
        let reading = project(DeviceKind::Other, Some(&negative), None, false);
        assert_eq!(reading.state["member_count"], 0);
    }

    #[test]
    fn energy_daily_rollups_render_their_totals() {
        let kind = DeviceKind::Sensor;
        let solar = json!({
            "date": "2026-12-18", "timezone": "America/Los_Angeles", "source": "sunrun",
            "complete": false, "solar_kwh": 12.34
        });
        let retained = seed(kind, BTreeMap::from([("energy_daily".into(), solar)]));
        assert!(retained["energy_daily"].get("source").is_none());
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.summary, "Solar 12.3 kWh");
        assert_eq!(reading.state["date"], "2026-12-18");
        assert_eq!(reading.state["complete"], false);

        let flows = json!({
            "date": "2026-12-18", "complete": true, "solar_kwh": 27.2, "consumption_kwh": 24.4,
            "grid_import_kwh": 2.6, "grid_export_kwh": 5.4, "self_consumed_kwh": 21.8,
            "battery_charge_kwh": 3.0, "battery_discharge_kwh": 2.5
        });
        let retained = seed(kind, BTreeMap::from([("energy_daily".into(), flows)]));
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.summary, "Solar 27.2 kWh, used 24.4 kWh, in 2.6 kWh, out 5.4 kWh");
        assert_eq!(reading.state["battery_discharge_kwh"], 2.5);
        assert_eq!(reading.state["self_consumed_kwh"], 21.8);

        let grid_only = json!({"date": "2026-12-18", "complete": true, "grid_import_kwh": 8.0});
        let retained = seed(kind, BTreeMap::from([("energy_daily".into(), grid_only)]));
        assert_eq!(project(kind, Some(&retained), None, false).summary, "In 8.0 kWh");
    }

    #[test]
    fn availability_flag_is_seeded_and_marks_device_offline() {
        let kind = DeviceKind::Light;
        assert_eq!(
            input(kind, "availability", &json!({"available": false, "extra": "ignored"})),
            Some(json!({"available": false}))
        );
        assert_eq!(
            input(kind, "availability", &json!({"status": "down", "available": false})),
            Some(json!({"status": "down", "available": false}))
        );

        let offline = seed(
            kind,
            BTreeMap::from([
                ("switch".into(), json!({"on": true})),
                ("availability".into(), json!({"available": false})),
            ]),
        );
        let reading = project(kind, Some(&offline), None, false);
        assert!(!reading.available);
        assert_eq!(reading.summary, "Offline");

        let online = seed(
            kind,
            BTreeMap::from([
                ("switch".into(), json!({"on": true})),
                ("availability".into(), json!({"available": true})),
            ]),
        );
        let reading = project(kind, Some(&online), None, false);
        assert!(reading.available);
        assert_eq!(reading.summary, "On");

        let conflicting = seed(
            kind,
            BTreeMap::from([
                ("switch".into(), json!({"on": true})),
                ("availability".into(), json!({"status": "down", "available": true})),
            ]),
        );
        assert!(!project(kind, Some(&conflicting), None, false).available);
    }

    #[test]
    fn thread_router_summaries_and_seed_drop_unexpected_fields() {
        let kind = DeviceKind::Other;
        let leader = json!({
            "state": "leader", "network_name": "HomeThread", "channel": 15,
            "router_count": 3, "pan_id": "0x1234", "ext_pan_id": "dead00beef00cafe",
            "NetworkKey": "00112233445566778899aabbccddeeff", "PSKc": "secret"
        });
        let retained = seed(kind, BTreeMap::from([("thread.router".into(), leader)]));
        assert!(retained["thread.router"].get("NetworkKey").is_none());
        assert!(retained["thread.router"].get("PSKc").is_none());
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.summary, "Leader, ch 15");
        assert_eq!(reading.state["channel"], 15);

        let router = BTreeMap::from([("thread.router".into(), json!({"state": "router", "router_count": 3}))]);
        assert_eq!(project(kind, Some(&router), None, false).summary, "Router, 3 routers");

        let single = BTreeMap::from([("thread.router".into(), json!({"state": "router", "router_count": 1}))]);
        assert_eq!(project(kind, Some(&single), None, false).summary, "Router, 1 router");
    }

    #[test]
    fn router_stats_summaries_format_link_and_downstream_rate() {
        let kind = DeviceKind::Other;
        let active = json!({
            "connection_status": "Connected", "connected": true,
            "external_ip": "198.51.100.4", "rx_bytes_per_sec": 1_550_000.0, "tx_bytes_per_sec": 125_000.0,
            "extra": "ignored"
        });
        let retained = seed(kind, BTreeMap::from([("router.stats".into(), active)]));
        assert!(retained["router.stats"].get("extra").is_none());
        assert_eq!(project(kind, Some(&retained), None, false).summary, "Connected, 12.4 Mbps down");

        let idle = BTreeMap::from([("router.stats".into(), json!({"connection_status": "Connected", "connected": true}))]);
        assert_eq!(project(kind, Some(&idle), None, false).summary, "Connected");

        let down = BTreeMap::from([("router.stats".into(), json!({"connection_status": "Disconnected", "connected": false, "rx_bytes_per_sec": 500_000.0}))]);
        assert_eq!(project(kind, Some(&down), None, false).summary, "Disconnected");
    }

    #[test]
    fn ipp_printer_summaries_show_queue_or_lowest_valid_marker() {
        let kind = DeviceKind::Other;
        let idle = json!({
            "state": "idle", "queued_jobs": 0, "state_reasons": ["none"],
            "markers": [
                {"name": "Cyan", "level_percent": 90, "level_status": "ok"},
                {"name": "Black", "level_percent": 82, "level_status": "ok", "serial": "private"},
                {"name": "Waste", "level_status": "some_remaining"}
            ]
        });
        let retained = seed(kind, BTreeMap::from([("printer".into(), idle)]));
        assert!(!retained["printer"].to_string().contains("private"));
        assert_eq!(project(kind, Some(&retained), None, false).summary, "Idle, Black 82%");

        let busy = BTreeMap::from([("printer".into(), json!({"state": "printing", "queued_jobs": 2, "markers": [{"name": "Black", "level_percent": 82}]}))]);
        assert_eq!(project(kind, Some(&busy), None, false).summary, "Printing, 2 queued");

        let stopped = BTreeMap::from([("printer".into(), json!({"state": "stopped", "queued_jobs": 0, "markers": [{"name": "Black", "level_percent": 10}]}))]);
        assert_eq!(project(kind, Some(&stopped), None, false).summary, "Stopped");
    }
    #[test]
    fn solar_forecast_summaries_stay_apart_from_measured_energy() {
        let kind = DeviceKind::Other;
        let forecast = json!({
            "date": "2026-06-01", "power_w": 2400, "today_kwh": 18.4, "remaining_today_kwh": 9.1,
            "tomorrow_kwh": 21, "peak_w": 4100, "peak_at": "2026-06-01T11:00:00Z",
            "updated_at": "2026-06-01T09:00:00Z", "extra": "ignored"
        });
        let raw = BTreeMap::from([("solar.forecast".into(), forecast)]);
        let retained = seed(kind, raw.clone());
        assert!(retained["solar.forecast"].get("extra").is_none());
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.state, project(kind, Some(&raw), None, false).state);
        assert_eq!(reading.summary, "2400 W expected, 18.4 kWh today, 21 kWh tomorrow");
        assert_eq!(reading.state["remaining_today_kwh"], 9.1);
        for measured in ["power_watts", "energy_kwh", "solar_kwh"] {
            assert!(reading.state.get(measured).is_none(), "{measured}");
        }

        let partial = BTreeMap::from([("solar.forecast".into(), json!({"power_w": -5, "today_kwh": 3}))]);
        assert_eq!(project(kind, Some(&partial), None, false).summary, "3 kWh today");
    }

    #[test]
    fn carbon_intensity_summaries_show_grams_and_clean_share() {
        let kind = DeviceKind::Other;
        let grid = json!({
            "zone": "DK-DK2", "carbon_intensity_g_per_kwh": 184, "renewable_percent": 62,
            "fossil_free_percent": 80, "is_estimated": false,
            "updated_at": "2026-06-01T09:00:00Z", "extra": "ignored"
        });
        let retained = seed(kind, BTreeMap::from([("carbon.intensity".into(), grid)]));
        assert!(retained["carbon.intensity"].get("extra").is_none());
        let reading = project(kind, Some(&retained), None, false);
        assert_eq!(reading.summary, "184 gCO2/kWh, 62% renewable");
        assert_eq!(reading.state["zone"], "DK-DK2");
        assert_eq!(reading.state["is_estimated"], false);

        let summary = |payload: Value| {
            project(kind, Some(&BTreeMap::from([("carbon.intensity".into(), payload)])), None, false).summary
        };
        assert_eq!(summary(json!({"carbon_intensity_g_per_kwh": 412.5})), "412.5 gCO2/kWh");
        assert_eq!(
            summary(json!({"carbon_intensity_g_per_kwh": 90, "renewable_percent": 140, "fossil_free_percent": 75})),
            "90 gCO2/kWh, 75% fossil-free"
        );
    }

    #[test]
    fn forecast_and_carbon_readings_drop_impossible_finite_values() {
        let kind = DeviceKind::Other;
        let forecast = |watts: f64, kwh: f64| {
            let payload = json!({
                "power_w": watts, "peak_w": watts, "today_kwh": kwh,
                "remaining_today_kwh": kwh, "tomorrow_kwh": kwh
            });
            BTreeMap::from([("solar.forecast".to_string(), payload)])
        };
        let carbon = |grams: f64| {
            let payload = json!({"carbon_intensity_g_per_kwh": grams});
            BTreeMap::from([("carbon.intensity".to_string(), payload)])
        };
        let (watts, kwh, grams) = (MAX_FORECAST_WATTS, MAX_FORECAST_KWH_PER_DAY, MAX_CARBON_G_PER_KWH);

        let edge = project(kind, Some(&forecast(watts, kwh)), None, false);
        assert_eq!(edge.summary, "40000000 W expected, 1000000 kWh today, 1000000 kWh tomorrow");
        assert_eq!(edge.state.len(), 5);
        let edge = project(kind, Some(&carbon(grams)), None, false);
        assert_eq!(edge.summary, "5000 gCO2/kWh");

        for impossible in [
            forecast(f64::MAX, f64::MAX),
            forecast(f64::MIN, f64::MIN),
            forecast(watts + 1.0, kwh + 1.0),
            carbon(f64::MAX),
            carbon(f64::MIN),
            carbon(grams + 1.0),
        ] {
            let reading = project(kind, Some(&impossible), None, false);
            assert_eq!(reading.summary, NO_DATA, "{impossible:?}");
            assert!(reading.state.is_empty(), "{impossible:?}");
            assert!(seed(kind, impossible).is_empty());
        }

        let mixed = BTreeMap::from([("solar.forecast".to_string(), json!({"power_w": f64::MAX, "today_kwh": 3}))]);
        assert_eq!(project(kind, Some(&mixed), None, false).summary, "3 kWh today");
    }
}
