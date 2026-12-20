//! Primitives shared by the script runtime and the legacy engine: refusal codes,
//! mount limits, clocks, setup targets, command normalisation and actuation progress.

use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use wrath_adapter_sdk::schemas::{parse_color_str, traits as wrath_traits};
use wrath_traits::{FieldSpec, FieldType, HueDegrees, TraitId, TraitSpec, Unit, UnitFloat};

use crate::codec::Command;
use crate::manifest::Derived;

/// The stable codes a refused request carries.
pub mod codes {
    /// The device could not be reached before sending the write.
    pub const DEVICE_UNREACHABLE: &str = "device_unreachable";
    /// The write timed out after being sent, or the device never reported its state.
    pub const DEVICE_TIMEOUT: &str = "device_timeout";
    /// The device or its cloud said no (an HTTP error, a refusal in the reply).
    pub const DEVICE_REFUSED: &str = "device_refused";
    /// The device's profile has no such trait, or the codec cannot do it.
    pub const UNSUPPORTED_CAPABILITY: &str = "unsupported_capability";
    /// A reply did not follow the protocol.
    pub const PROTOCOL_ERROR: &str = "protocol_error";
    /// Something that moves did not start moving.
    pub const NOT_CONFIRMED: &str = "not_confirmed";
}

/// The most devices one plugin mounts.
pub const MAX_DEVICES: usize = 256;
/// The longest slug.
pub const MAX_SLUG_LEN: usize = 48;

/// The hub's time and chance, as a codec sees them.
#[async_trait]
pub trait Clock: Send + Sync {
    /// Wait for a script timer. Replay clocks can advance without a real delay.
    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> i64;
    /// A fresh seed.
    fn random_seed(&self) -> u64;
}

/// The computer's clock and the standard library's per-process random keys.
#[derive(Debug, Default)]
pub struct SystemClock {
    counter: AtomicU64,
}

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default()
    }

    fn random_seed(&self) -> u64 {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(self.counter.fetch_add(1, Ordering::Relaxed));
        hasher.finish()
    }
}

/// A clock a test sets by hand: the same run gives the same codec inputs.
#[derive(Debug, Default)]
pub struct ManualClock {
    now_ms: AtomicI64,
    seed: AtomicU64,
}

impl ManualClock {
    /// A clock at `now_ms` whose seeds count up from `seed`.
    pub fn new(now_ms: i64, seed: u64) -> Self {
        Self {
            now_ms: AtomicI64::new(now_ms),
            seed: AtomicU64::new(seed),
        }
    }

    /// Moves the clock forward.
    pub fn advance(&self, ms: i64) {
        self.now_ms.fetch_add(ms, Ordering::Relaxed);
    }
}

#[async_trait]
impl Clock for ManualClock {
    async fn sleep(&self, duration: Duration) {
        self.advance(duration.as_millis() as i64);
        tokio::task::yield_now().await;
    }

    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::Relaxed)
    }

    fn random_seed(&self) -> u64 {
        self.seed.fetch_add(1, Ordering::Relaxed)
    }
}

/// One address a person typed into the setup form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub host: String,
}

impl Target {
    /// A target.
    pub fn new(name: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            host: host.into(),
        }
    }

    /// The items of the form's `targets` group in `settings` (`{"lights": [{"name", "host"}]}`).
    pub fn from_settings(derived: &Derived, settings: &Value) -> Vec<Target> {
        let Some(key) = &derived.discovery.targets else {
            return Vec::new();
        };
        settings
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        let host = item.get("host")?.as_str()?.trim().to_string();
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|n| !n.is_empty())
                            .unwrap_or(&host)
                            .to_string();
                        Some(Target { name, host })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Commands use canonical writable names. Keep device-specific extensions intact.
fn normalise_fields(
    spec: &TraitSpec,
    object: &mut serde_json::Map<String, Value>,
    derived: &Derived,
) {
    for field in spec.fields.iter().filter(|f| f.writable) {
        for &alias in field.aliases {
            // Some compatibility spellings are fields in their own right. Keep
            // both when supplied so a codec can reject conflicting valve writes.
            if spec.field(alias).is_some() && object.contains_key(field.canonical) {
                continue;
            }
            if let Some(value) = object.remove(alias) {
                object.entry(field.canonical).or_insert(value);
            }
        }
        let (Some(bounds), Some(value)) = (field.bounds(), object.get_mut(field.canonical)) else {
            continue;
        };
        let Some(n) = value.as_f64() else { continue };
        if field.step() == Some(1.) {
            // Preserve integer wire types. A fractional channel is invalid.
            if n.fract() == 0. {
                *value = json!(bounds.clamp(n) as i64);
            }
        } else if bounds == UnitFloat::BOUNDS {
            let level = UnitFloat::clamped(n);
            // WiZ reserves zero for off and dims in whole percentages.
            *value = if derived.id == "wiz" && spec.id == TraitId::Brightness && level.as_f64() > 0.
            {
                json!(UnitFloat::from_percent(
                    level.to_percent_u8().max(10).into()
                ))
            } else {
                json!(level)
            };
        } else {
            *value = json!(bounds.clamp(n));
        }
    }
}

/// A request as the codec sees it: kelvin from mireds and clamped to `[ranges] kelvin`, levels
/// and positions clamped to 0..1. The engine and `tests/replies.toml` both use it.
pub fn normalise_command(derived: &Derived, trait_name: &str, payload: &Value) -> Command {
    let mut payload = payload.clone();
    if let (Some(spec), Some(object)) = (wrath_traits::lookup(trait_name), payload.as_object_mut())
    {
        match spec.id {
            TraitId::ColorTemp => {
                let kelvin = object.get("kelvin").and_then(Value::as_f64).or_else(|| {
                    object
                        .get("mireds")
                        .and_then(Value::as_f64)
                        .filter(|m| *m > 0.0)
                        .map(|m| 1_000_000.0 / m)
                });
                if let Some(kelvin) = kelvin {
                    let (low, high) = derived.kelvin;
                    let clamped = kelvin.round().clamp(f64::from(low), f64::from(high)) as u32;
                    object.insert("kelvin".to_string(), json!(clamped));
                    object.remove("mireds");
                }
            }
            TraitId::Color => {
                // Keep the actual channels, including intensity, for RGB read-back.
                if let Some(rgb) = object
                    .get("hex")
                    .and_then(Value::as_str)
                    .and_then(|raw| parse_color_str(raw).ok())
                {
                    object.remove("hex");
                    object.insert("r".into(), rgb.r.into());
                    object.insert("g".into(), rgb.g.into());
                    object.insert("b".into(), rgb.b.into());
                }
            }
            _ => {}
        }
        normalise_fields(spec, object, derived);
    }
    Command {
        current: None,
        trait_name: trait_name.to_string(),
        payload,
    }
}

fn tolerance(field: &FieldSpec) -> f64 {
    let FieldType::Number { unit, bounds, .. } = field.ty else {
        return 0.;
    };
    match unit {
        Unit::Kelvin => 50.,
        // A thermostat may round to the nearest half degree.
        Unit::Celsius if field.writable => 0.25,
        Unit::Celsius => 2.,
        Unit::Percent => 0.02 * wrath_traits::Percent::BOUNDS.max,
        _ if bounds == Some(HueDegrees::BOUNDS) => 2.,
        _ if bounds == Some(UnitFloat::BOUNDS) && field.canonical == "volume" => 0.01,
        _ if bounds == Some(UnitFloat::BOUNDS) => 0.02,
        _ if field.canonical == "mireds" => 5.,
        _ if field.step().is_some() => 0.,
        _ => 0.02,
    }
}

/// Whether every key shared by both payloads agrees and at least one is shared.
pub fn matches_request(requested: &Value, reported: &Value) -> bool {
    matches_fields(None, requested, reported)
}

fn matches_fields(spec: Option<&TraitSpec>, requested: &Value, reported: &Value) -> bool {
    let (Some(req), Some(rep)) = (requested.as_object(), reported.as_object()) else {
        return requested == reported;
    };
    let mut compared = false;
    for (key, want) in req {
        let field = match spec {
            Some(s) => s
                .fields
                .iter()
                .find(|f| f.canonical == key || f.aliases.contains(&key.as_str())),
            None => wrath_traits::ALL_TRAITS.iter().find_map(|s| s.field(key)),
        };
        let got = match (spec, field) {
            (Some(_), Some(f)) => f.read(reported, Some).map(|(_, v)| v),
            _ => rep.get(key),
        };
        let Some(got) = got else {
            if field.is_some_and(|f| f.writable)
                && spec.is_some_and(|s| matches!(s.id, TraitId::Thermostat | TraitId::Fan))
            {
                return false;
            }
            continue;
        };
        compared = true;
        let same = match (want.as_f64(), got.as_f64()) {
            (Some(w), Some(g)) => (w - g).abs() <= field.map_or(0.02, tolerance),
            _ => want == got,
        };
        if !same {
            return false;
        }
    }
    compared
}

/// Where something that moves is, relative to what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    AtTarget,
    Moving,
    NotMoving,
}

/// Only an observed axis can confirm motion. A reported target can be an
/// immediate echo, even while the blind is stationary.
fn cover_progress(
    spec: &TraitSpec,
    requested: &Value,
    reported: &Value,
    previous: Option<&Value>,
) -> Progress {
    let action = requested["action"].as_str();
    let state = reported["state"].as_str();
    if action == Some("stop") {
        return if matches!(state, Some("stopped" | "open" | "closed")) {
            Progress::AtTarget
        } else {
            Progress::NotMoving
        };
    }
    let mut result = None;
    for field in spec
        .fields
        .iter()
        .filter(|f| f.writable && f.bounds() == Some(UnitFloat::BOUNDS))
    {
        let axis = field
            .canonical
            .strip_prefix("target_")
            .unwrap_or(field.canonical);
        let target = field
            .read_f64(requested)
            .or(match (field.canonical, action) {
                ("position", Some("open")) => Some(UnitFloat::BOUNDS.max),
                ("position", Some("close")) => Some(UnitFloat::BOUNDS.min),
                _ => None,
            });
        let Some(target) = target else { continue };
        let current = spec.read_f64(reported, axis);
        let before = previous.and_then(|p| spec.read_f64(p, axis));
        let close = |n: f64| (n - target).abs() <= tolerance(field);
        // Only the lift axis has named end stops and travel directions.
        let direction = if axis == "position" { state } else { None };
        let progress = match (action, direction) {
            (Some("open"), Some("opening")) | (Some("close"), Some("closing")) => Progress::Moving,
            (Some("open"), Some("closing")) | (Some("close"), Some("opening")) => {
                return Progress::NotMoving
            }
            _ if current.is_some_and(close)
                || direction == Some("open") && close(UnitFloat::BOUNDS.max)
                || direction == Some("closed") && close(UnitFloat::BOUNDS.min) =>
            {
                Progress::AtTarget
            }
            (_, Some("opening")) if current.or(before).is_none_or(|n| target > n) => {
                Progress::Moving
            }
            (_, Some("closing")) if current.or(before).is_none_or(|n| target < n) => {
                Progress::Moving
            }
            _ if current
                .zip(before)
                .is_some_and(|(n, old)| (target - n).abs() + 0.005 < (target - old).abs()) =>
            {
                Progress::Moving
            }
            _ => return Progress::NotMoving,
        };
        if result != Some(Progress::Moving) {
            result = Some(progress);
        }
    }
    result.unwrap_or(Progress::NotMoving)
}

/// Whether an actuating trait is at the target, moving toward it, or neither.
pub fn progress(
    trait_name: &str,
    requested: &Value,
    reported: &Value,
    previous: Option<&Value>,
) -> Progress {
    let spec = wrath_traits::lookup(trait_name);
    match spec.map(|s| s.id) {
        Some(TraitId::MediaPlayer) if requested.get("action").is_some() => {
            let confirmed = match requested["action"].as_str() {
                Some("play") => reported["state"] == "playing",
                Some("pause") => reported["state"] == "paused",
                Some("stop") => {
                    matches!(reported["state"].as_str(), Some("idle" | "off" | "paused"))
                }
                Some("next" | "previous") => {
                    previous.is_some_and(|v| v["title"] != reported["title"])
                }
                Some("mute") => reported["muted"] == true,
                Some("unmute") => reported["muted"] == false,
                Some("set_volume") => {
                    let volume = wrath_traits::MEDIA_PLAYER
                        .field("volume")
                        .expect("catalog volume");
                    volume
                        .read_f64(requested)
                        .zip(volume.read_f64(reported))
                        .is_some_and(|(a, b)| (a - b).abs() <= tolerance(volume))
                }
                Some("select_source") => {
                    requested["source"].is_string() && requested["source"] == reported["source"]
                }
                _ => false,
            };
            if confirmed {
                Progress::AtTarget
            } else {
                Progress::NotMoving
            }
        }
        Some(id @ (TraitId::Cover | TraitId::Blind)) => {
            cover_progress(id.spec(), requested, reported, previous)
        }
        Some(TraitId::Lock) => {
            let Some(want) = requested.get("locked").and_then(Value::as_bool) else {
                return Progress::NotMoving;
            };
            if reported.get("locked").and_then(Value::as_bool) == Some(want) {
                return Progress::AtTarget;
            }
            match reported["state"].as_str() {
                Some("locking") if want => Progress::Moving,
                Some("unlocking") if !want => Progress::Moving,
                _ => Progress::NotMoving,
            }
        }
        Some(TraitId::Valve) => {
            let read = |v| wrath_traits::VALVE.read_bool(v, "active");
            if read(requested).is_some_and(|want| read(reported) == Some(want)) {
                Progress::AtTarget
            } else {
                Progress::NotMoving
            }
        }
        Some(TraitId::SecuritySystem) => {
            let Some(want) = requested["target_state"]
                .as_str()
                .or_else(|| requested["state"].as_str())
            else {
                return Progress::NotMoving;
            };
            if reported["state"].as_str() == Some(want) {
                return Progress::AtTarget;
            }
            let shows_arming = ["mode", "state"]
                .iter()
                .any(|key| matches!(reported[key].as_str(), Some("arming" | "pending")));
            if want != "disarmed" && shows_arming {
                Progress::Moving
            } else {
                Progress::NotMoving
            }
        }
        _ => {
            if matches_fields(spec, requested, reported) {
                Progress::AtTarget
            } else {
                Progress::NotMoving
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::PluginManifest;

    #[test]
    fn commands_follow_writable_catalog_bounds_and_aliases() {
        let derived = PluginManifest::parse(include_str!("../tests/fixtures/shelly/plugin.toml"))
            .unwrap()
            .derive()
            .unwrap();
        let command = |name, value| normalise_command(&derived, name, &value).payload;
        for spec in wrath_traits::PLUGIN_PROFILES {
            for field in spec
                .fields
                .iter()
                .filter(|f| f.writable && f.bounds() == Some(UnitFloat::BOUNDS))
            {
                for (input, expected) in [(-1., 0.), (0.6, 0.6), (2., 1.)] {
                    let result = command(spec.name, json!({(field.canonical):input}));
                    assert_eq!(
                        field.read_f64(&result),
                        Some(expected),
                        "{}.{}",
                        spec.name,
                        field.canonical
                    );
                }
            }
        }
        assert_eq!(command("fan", json!({"speed":120})), json!({"speed":100.0}));
        assert_eq!(command("fan", json!({"speed":42})), json!({"speed":42.0}));
        assert_eq!(
            command(
                "thermostat",
                json!({"heat_celsius":19, "cool_celsius":25, "target_mode":"auto"})
            ),
            json!({"heat_setpoint_celsius":19, "cool_setpoint_celsius":25, "mode":"auto"})
        );
        assert_eq!(
            command("color", json!({"r":300,"g":2,"b":-5})),
            json!({"r":255,"g":2,"b":0})
        );
        assert_eq!(command("custom", json!({"level":42})), json!({"level":42}));
    }

    #[test]
    fn blind_confirmation_tracks_the_observed_axis_for_each_target() {
        for (key, axis) in [
            ("target_position", "position"),
            ("target_tilt", "tilt"),
            ("vertical_tilt", "vertical_tilt"),
            ("target_vertical_tilt", "vertical_tilt"),
        ] {
            let request = json!({(key):0.7});
            let check = |value| {
                progress(
                    "blind",
                    &request,
                    &json!({(axis):value}),
                    Some(&json!({(axis):0.2})),
                )
            };
            assert_eq!(check(0.69), Progress::AtTarget);
            assert_eq!(check(0.4), Progress::Moving);
            assert_eq!(check(0.1), Progress::NotMoving);
        }
        let request = json!({"target_position":1, "target_tilt":0.3});
        assert_eq!(
            progress(
                "blind",
                &request,
                &json!({"position":1,"target_tilt":0.3}),
                None
            ),
            Progress::NotMoving
        );
    }

    #[test]
    fn read_back_uses_the_field_units_and_requires_requested_setpoints() {
        let check = |family, request, state| progress(family, &request, &state, None);
        assert_eq!(
            check("fan", json!({"speed":50}), json!({"speed":51})),
            Progress::AtTarget
        );
        assert_eq!(
            check("fan", json!({"speed":50}), json!({"speed":53})),
            Progress::NotMoving
        );
        let request = json!({"heat_celsius":19.25, "cool_setpoint_celsius":25});
        for (report, expected) in [
            (
                json!({"heat_setpoint_celsius":19, "cooling_threshold":25}),
                Progress::AtTarget,
            ),
            (
                json!({"heat_celsius":19, "cool_celsius":25.26}),
                Progress::NotMoving,
            ),
            (json!({"heat_celsius":19}), Progress::NotMoving),
        ] {
            assert_eq!(check("thermostat", request.clone(), report), expected);
        }
    }

    #[test]
    fn manual_clock_advances_and_counts_seeds() {
        let clock = ManualClock::new(1_000, 7);
        assert_eq!(clock.now_ms(), 1_000);
        clock.advance(250);
        assert_eq!(clock.now_ms(), 1_250);
        assert_eq!(clock.random_seed(), 7);
        assert_eq!(clock.random_seed(), 8);
    }

    #[test]
    fn targets_come_from_the_settings_group_and_default_their_name() {
        let derived = PluginManifest::parse(include_str!("../tests/fixtures/shelly/plugin.toml"))
            .unwrap()
            .derive()
            .unwrap();
        let key = derived
            .discovery
            .targets
            .clone()
            .expect("shelly declares targets");
        let settings = json!({(key): [
            {"name": " Lamp ", "host": " 192.0.2.2 "},
            {"name": "", "host": "192.0.2.3"},
            {"name": "No host"}
        ]});
        assert_eq!(
            Target::from_settings(&derived, &settings),
            vec![
                Target::new("Lamp", "192.0.2.2"),
                Target::new("192.0.2.3", "192.0.2.3")
            ]
        );
    }
}
