//! Pure ZCL-to-Wrath schema projection for the native Zigbee coordinator shell.
//!
//! This module is strictly sans-IO: it holds no lock, reads no clock, and performs no I/O.
//! It maps interviewed `wrath-zigbee` endpoints and ZCL attribute reports/notifications into
//! canonical Wrath schemas (`switch@1`, `brightness@1`, `color@1`, `color_temp@1`, `lock@1`,
//! `cover@1`, `thermostat@1`, `temperature@1`, `humidity@1`, `illuminance@1`, `occupancy@1`,
//! `battery@1`, `contact@1`, `motion@1`, `leak@1`, `smoke@1`, `co@1`, and `availability@1`),
//! and compiles inbound Wrath bus commands into typed `wrath-zigbee` ZCL actions.
//!
//! Safety-critical barrier capabilities (`lock@1` and `cover@1`) NEVER emit optimistic state
//! on a command: command resolution takes `&self` and returns only wire actions, so state
//! facts can only be produced when the device itself reports back over ZCL.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{json, Map, Value};
use wrath_adapter_sdk::pure::{SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::schemas::{parse_identify_duration_s, IDENTIFY_REQUEST_SCHEMA};
use wrath_zigbee::coordinator::CoordinatorEvent;
use wrath_zigbee::ids::{AttributeId, ClusterId, EndpointId, Eui64, UnicastAddr};
use wrath_zigbee::zcl::clusters::{
    self, decode_attribute, Attribute, Centidegrees, ClusterCommand, ClusterNotification,
    ColorAttribute, ColorCommand, DoorLockAttribute, DoorLockCommand, EnrollResponseCode, Hue,
    HueDirection, IasReading, IasZoneAttribute, IasZoneCommand, IdentifyCommand, Level,
    LevelCommand, LockState, Mireds, OccupancyAttribute, OnOffCommand, Percent, PinCode,
    PowerAttribute, Saturation, SystemMode, ThermostatAttribute, TransitionTime,
    WindowCoveringAttribute, WindowCoveringCommand, ZoneStatus, ZoneType,
};
use wrath_zigbee::zcl::{AttributeRecord, FrameType, ReadAttributeResult, ZclValue};
use wrath_zigbee::zdo::SimpleDescriptor;

use super::availability::{
    apply_availability, AvailabilityEvent, AvailabilityStatus, DeviceAvailability,
};
use crate::codec::{
    assign_display_names, capability_key, parse_availability_key, parse_capability_key,
    xy_to_hue_saturation,
    DisplayNameRequest, ZigbeeCapability, LOW_BATTERY_PERCENT, MAX_BRIGHTNESS_RAW,
    MAX_COLOR_TEMP_KELVIN, MAX_MIREDS, MAX_SETPOINT_CELSIUS, MIN_COLOR_TEMP_KELVIN, MIN_MIREDS,
    MIN_SETPOINT_CELSIUS,
};

/// ZCL IAS Zone attribute: Zone Type (`0x0001`).
const IAS_ATTR_ZONE_TYPE: AttributeId = AttributeId::new(0x0001);
/// ZCL IAS Zone attribute: Zone Status (`0x0002`).
const IAS_ATTR_ZONE_STATUS: AttributeId = AttributeId::new(0x0002);

/// ZCL Thermostat attribute: Occupied Cooling Setpoint (`0x0011`).
const THERMOSTAT_ATTR_OCCUPIED_COOLING_SETPOINT: AttributeId = AttributeId::new(0x0011);
/// ZCL Thermostat attribute: Occupied Heating Setpoint (`0x0012`).
const THERMOSTAT_ATTR_OCCUPIED_HEATING_SETPOINT: AttributeId = AttributeId::new(0x0012);
/// ZCL Thermostat attribute: System Mode (`0x001C`).
const THERMOSTAT_ATTR_SYSTEM_MODE: AttributeId = AttributeId::new(0x001C);

/// Canonical deterministic thing-key slug derived from a device's IEEE address (`Eui64`).
///
/// Always 16 lowercase hexadecimal characters (for example, `001788010bccddee`), which is
/// collision-free and always a valid Wrath path segment.
#[must_use]
pub fn device_slug(eui64: Eui64) -> String {
    let bytes = eui64.to_be_bytes();
    let mut out = String::with_capacity(16);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Errors produced when compiling a Wrath bus command into ZCL wire actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionError {
    /// The target thing key does not correspond to a known, interviewed native device capability.
    UnknownThing(String),
    /// The command schema or payload is invalid or unsupported for the target capability.
    UnsupportedCommand(String),
}

impl ProjectionError {
    /// Machine-readable `adapter.error@1` code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnknownThing(_) => "unknown_thing",
            Self::UnsupportedCommand(_) => "unsupported_command",
        }
    }
}

impl fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownThing(msg) | Self::UnsupportedCommand(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ProjectionError {}

/// One ZCL action to transmit to a device endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeZclAction {
    /// A cluster-specific client-to-server ZCL command.
    ClusterCommand(ClusterCommand),
    /// A global Write Attributes command on `cluster`.
    WriteAttributes {
        /// Target ZCL cluster.
        cluster: ClusterId,
        /// Attribute records to write.
        records: Vec<AttributeRecord>,
    },
}

/// A compiled bus command ready for transmission through `CoordinatorEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCommand {
    /// Target device IEEE address.
    pub eui64: Eui64,
    /// Target device short address.
    pub node: UnicastAddr,
    /// Target application endpoint.
    pub endpoint: EndpointId,
    /// Target capability.
    pub capability: ZigbeeCapability,
    /// Wire actions to transmit.
    pub actions: Vec<NativeZclAction>,
}

/// One Wrath thing discovered from an interviewed device's clusters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedThing {
    /// Relative key under the adapter's owned prefix (e.g. `001788010bccddee/switch`).
    pub key: ThingKey,
    /// Schema emitted by this thing.
    pub schema: SchemaTag,
    /// Whether this thing accepts bus commands on `schema`.
    pub commandable: bool,
    /// Whether this thing accepts `identify.request@1` because its endpoint supports ZCL Identify (`0x0003`).
    pub identifiable: bool,
    /// Whether this thing is `SafetyClass::Critical`.
    pub critical: bool,
}

/// Pure output returned when [`NativeProjector`] folds one [`CoordinatorEvent`].
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ProjectedOutput {
    /// Things to ensure are mounted on the bus.
    pub mounts: Vec<ProjectedThing>,
    /// State deltas to emit on the bus (never optimistic).
    pub deltas: Vec<ThingDelta>,
    /// Follow-up ZCL Read Attributes requests (e.g. IAS Zone type/status discovery).
    pub follow_up_reads: Vec<(UnicastAddr, EndpointId, ClusterId, Vec<AttributeId>)>,
    /// Follow-up ZCL cluster commands (e.g. IAS Zone Enroll Response).
    pub follow_up_commands: Vec<(UnicastAddr, EndpointId, ClusterCommand)>,
    /// Capability things whose display name is new or changed, with that name.
    pub names: Vec<(ThingKey, String)>,
}

/// The name a native device is shown by before a person names it: `Zigbee` and the end of
/// its IEEE address (`001788010bccddee` is `Zigbee ddee`).
#[must_use]
pub fn native_device_name(slug: &str) -> String {
    let short = slug.get(slug.len().saturating_sub(4)..).unwrap_or(slug);
    format!("Zigbee {short}")
}

/// Maps a list of interviewed [`SimpleDescriptor`]s (and optional discovered IAS [`ZoneType`])
/// into Wrath capabilities paired with the first application endpoint that serves each cluster.
#[must_use]
pub fn capabilities_from_endpoints(
    endpoints: &[SimpleDescriptor],
    ias_zone_type: Option<ZoneType>,
) -> BTreeMap<ZigbeeCapability, EndpointId> {
    let mut caps = BTreeMap::new();
    for desc in endpoints {
        for &cluster in &desc.input_clusters {
            match cluster {
                clusters::ON_OFF => {
                    caps.entry(ZigbeeCapability::Switch)
                        .or_insert(desc.endpoint);
                }
                clusters::LEVEL_CONTROL => {
                    caps.entry(ZigbeeCapability::Brightness)
                        .or_insert(desc.endpoint);
                }
                clusters::COLOR_CONTROL => {
                    caps.entry(ZigbeeCapability::Color).or_insert(desc.endpoint);
                    caps.entry(ZigbeeCapability::ColorTemp)
                        .or_insert(desc.endpoint);
                }
                clusters::DOOR_LOCK => {
                    caps.entry(ZigbeeCapability::Lock).or_insert(desc.endpoint);
                }
                clusters::WINDOW_COVERING => {
                    caps.entry(ZigbeeCapability::Cover).or_insert(desc.endpoint);
                }
                clusters::THERMOSTAT => {
                    caps.entry(ZigbeeCapability::Thermostat)
                        .or_insert(desc.endpoint);
                }
                clusters::TEMPERATURE_MEASUREMENT => {
                    caps.entry(ZigbeeCapability::Temperature)
                        .or_insert(desc.endpoint);
                }
                clusters::RELATIVE_HUMIDITY => {
                    caps.entry(ZigbeeCapability::Humidity)
                        .or_insert(desc.endpoint);
                }
                clusters::ILLUMINANCE_MEASUREMENT => {
                    caps.entry(ZigbeeCapability::Illuminance)
                        .or_insert(desc.endpoint);
                }
                clusters::OCCUPANCY_SENSING => {
                    caps.entry(ZigbeeCapability::Occupancy)
                        .or_insert(desc.endpoint);
                }
                clusters::POWER_CONFIGURATION => {
                    caps.entry(ZigbeeCapability::Battery)
                        .or_insert(desc.endpoint);
                }
                clusters::IAS_ZONE => {
                    if let Some(cap) = ias_zone_type.and_then(ias_zone_capability) {
                        caps.entry(cap).or_insert(desc.endpoint);
                    }
                }
                _ => {}
            }
        }
    }
    strip_barrier_switch(&mut caps);
    caps
}

/// Whether a capability set holds a barrier (`lock@1` or `cover@1`, both Critical).
fn has_barrier(caps: &BTreeMap<ZigbeeCapability, EndpointId>) -> bool {
    caps.keys().any(|capability| capability.is_critical())
}

/// Removes a Standard `switch@1` from a device that also has a barrier, as the Zigbee2MQTT
/// projection does, so a switch command can never actuate a lock or a cover. Returns whether a
/// switch was removed.
fn strip_barrier_switch(caps: &mut BTreeMap<ZigbeeCapability, EndpointId>) -> bool {
    has_barrier(caps) && caps.remove(&ZigbeeCapability::Switch).is_some()
}

/// Maps an IAS [`ZoneType`] to its standard Wrath sensor capability.
#[must_use]
pub const fn ias_zone_capability(zone_type: ZoneType) -> Option<ZigbeeCapability> {
    match zone_type {
        ZoneType::ContactSwitch => Some(ZigbeeCapability::Contact),
        ZoneType::Motion => Some(ZigbeeCapability::Motion),
        ZoneType::Water => Some(ZigbeeCapability::Leak),
        ZoneType::Fire => Some(ZigbeeCapability::Smoke),
        ZoneType::CarbonMonoxide => Some(ZigbeeCapability::Co),
        ZoneType::Vibration | ZoneType::KeyFob | ZoneType::Keypad | ZoneType::Other(_) => None,
    }
}

/// Compiles an `identify.request@1` payload into a ZCL Identify (`0x0003`/`0x00`) action.
///
/// Validates `duration_s` (`1..=60`, defaulting to `10` when omitted) via the shared SDK helper.
pub fn encode_identify_command(payload: &Value) -> Result<Vec<NativeZclAction>, ProjectionError> {
    let duration_s = parse_identify_duration_s(payload)
        .map_err(|err| ProjectionError::UnsupportedCommand(err.to_string()))?;
    Ok(vec![NativeZclAction::ClusterCommand(
        ClusterCommand::Identify(IdentifyCommand::Identify {
            identify_time: duration_s,
        }),
    )])
}

/// Compiles one Wrath bus command payload for `capability` into typed ZCL wire actions.
///
/// Strictly parses every field at the boundary and rejects unknown or out-of-range inputs.
pub fn encode_command(
    capability: ZigbeeCapability,
    payload: &Value,
) -> Result<Vec<NativeZclAction>, ProjectionError> {
    encode_capability_command(capability, payload, None)
}

fn encode_capability_command(
    capability: ZigbeeCapability,
    payload: &Value,
    cached_mode: Option<SystemMode>,
) -> Result<Vec<NativeZclAction>, ProjectionError> {
    match capability {
        ZigbeeCapability::Switch => {
            let on = required_bool(payload, "on")?;
            let cmd = if on {
                OnOffCommand::On
            } else {
                OnOffCommand::Off
            };
            Ok(vec![NativeZclAction::ClusterCommand(
                ClusterCommand::OnOff(cmd),
            )])
        }
        ZigbeeCapability::Brightness => {
            let fraction = required_fraction(payload, "level")?;
            let raw = (fraction * MAX_BRIGHTNESS_RAW)
                .round()
                .clamp(0.0, MAX_BRIGHTNESS_RAW) as u8;
            let level = Level::new(raw)
                .map_err(|err| ProjectionError::UnsupportedCommand(err.to_string()))?;
            Ok(vec![NativeZclAction::ClusterCommand(
                ClusterCommand::Level(LevelCommand::MoveToLevel {
                    level,
                    transition: TransitionTime(0),
                    with_on_off: true,
                }),
            )])
        }
        ZigbeeCapability::Color => {
            let (hue, saturation) = wrath_adapter_sdk::parse_color_payload(payload)
                .map_err(ProjectionError::UnsupportedCommand)?;
            let zcl_hue = hue
                .map(|h| Hue::new((h * 254.0 / 360.0).round() as u8))
                .transpose()
                .map_err(|err| ProjectionError::UnsupportedCommand(err.to_string()))?;
            let zcl_sat = saturation
                .map(|s| Saturation::new((s * 254.0).round() as u8))
                .transpose()
                .map_err(|err| ProjectionError::UnsupportedCommand(err.to_string()))?;
            let cmd = match (zcl_hue, zcl_sat) {
                (Some(hue), Some(saturation)) => ColorCommand::MoveToHueAndSaturation {
                    hue,
                    saturation,
                    transition: TransitionTime(0),
                },
                (Some(hue), None) => ColorCommand::MoveToHue {
                    hue,
                    direction: HueDirection::Shortest,
                    transition: TransitionTime(0),
                },
                (None, Some(saturation)) => ColorCommand::MoveToSaturation {
                    saturation,
                    transition: TransitionTime(0),
                },
                (None, None) => {
                    return Err(ProjectionError::UnsupportedCommand(
                        "color command requires 'hue' and/or 'saturation'".to_string(),
                    ))
                }
            };
            Ok(vec![NativeZclAction::ClusterCommand(
                ClusterCommand::Color(cmd),
            )])
        }
        ZigbeeCapability::ColorTemp => {
            let mireds = optional_number(payload, "mireds")?;
            let kelvin = optional_number(payload, "kelvin")?;
            let raw_mireds = match (mireds, kelvin) {
                (Some(m), _) if (MIN_MIREDS..=MAX_MIREDS).contains(&m) => m.round() as u16,
                (Some(_), _) => {
                    return Err(ProjectionError::UnsupportedCommand(format!(
                        "mireds must be within {MIN_MIREDS}..={MAX_MIREDS}"
                    )))
                }
                (None, Some(k)) if (MIN_COLOR_TEMP_KELVIN..=MAX_COLOR_TEMP_KELVIN).contains(&k) => {
                    (1_000_000.0 / k).round().clamp(MIN_MIREDS, MAX_MIREDS) as u16
                }
                (None, Some(_)) => {
                    return Err(ProjectionError::UnsupportedCommand(format!(
                        "kelvin must be within {MIN_COLOR_TEMP_KELVIN}..={MAX_COLOR_TEMP_KELVIN}"
                    )))
                }
                _ => {
                    return Err(ProjectionError::UnsupportedCommand(
                        "color_temp command requires 'mireds' or 'kelvin'".to_string(),
                    ))
                }
            };
            let mireds = Mireds::new(raw_mireds)
                .map_err(|err| ProjectionError::UnsupportedCommand(err.to_string()))?;
            Ok(vec![NativeZclAction::ClusterCommand(
                ClusterCommand::Color(ColorCommand::MoveToColorTemperature {
                    mireds,
                    transition: TransitionTime(0),
                }),
            )])
        }
        ZigbeeCapability::Lock => {
            let locked = required_bool(payload, "locked")?;
            let pin = match payload.get("pin") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) => Some(
                    PinCode::new(text.as_bytes().to_vec())
                        .map_err(|err| ProjectionError::UnsupportedCommand(err.to_string()))?,
                ),
                Some(_) => {
                    return Err(ProjectionError::UnsupportedCommand(
                        "lock 'pin' must be a string".to_string(),
                    ))
                }
            };
            let cmd = if locked {
                DoorLockCommand::Lock(pin)
            } else {
                DoorLockCommand::Unlock(pin)
            };
            Ok(vec![NativeZclAction::ClusterCommand(
                ClusterCommand::DoorLock(cmd),
            )])
        }
        ZigbeeCapability::Cover => {
            let action = match payload.get("action") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return Err(ProjectionError::UnsupportedCommand(
                        "cover 'action' must be a string".to_string(),
                    ))
                }
            };
            let position = optional_number(payload, "position")?;
            let tilt = optional_number(payload, "tilt")?;
            if action.is_some() && (position.is_some() || tilt.is_some()) {
                return Err(ProjectionError::UnsupportedCommand(
                    "cover command accepts either 'action' or 'position'/'tilt', never both"
                        .to_string(),
                ));
            }
            if let Some(action) = action {
                let cmd = match action.trim().to_ascii_lowercase().as_str() {
                    "open" => WindowCoveringCommand::UpOpen,
                    "close" => WindowCoveringCommand::DownClose,
                    "stop" => WindowCoveringCommand::Stop,
                    other => {
                        return Err(ProjectionError::UnsupportedCommand(format!(
                            "unsupported cover action '{other}'; expected open, close, or stop"
                        )))
                    }
                };
                return Ok(vec![NativeZclAction::ClusterCommand(
                    ClusterCommand::WindowCovering(cmd),
                )]);
            }
            if position.is_none() && tilt.is_none() {
                return Err(ProjectionError::UnsupportedCommand(
                    "cover command requires 'action', 'position', or 'tilt'".to_string(),
                ));
            }
            let mut actions = Vec::new();
            if let Some(pos) = position {
                let pct = fraction_to_zcl_closed_percent("cover position", pos)?;
                actions.push(NativeZclAction::ClusterCommand(
                    ClusterCommand::WindowCovering(WindowCoveringCommand::GoToLiftPercent(pct)),
                ));
            }
            if let Some(tilt) = tilt {
                let pct = fraction_to_zcl_closed_percent("cover tilt", tilt)?;
                actions.push(NativeZclAction::ClusterCommand(
                    ClusterCommand::WindowCovering(WindowCoveringCommand::GoToTiltPercent(pct)),
                ));
            }
            Ok(actions)
        }
        ZigbeeCapability::Thermostat => {
            let target = optional_number(payload, "target_celsius")?;
            let mode = match payload.get("mode") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(parse_thermostat_mode(s)?),
                Some(_) => {
                    return Err(ProjectionError::UnsupportedCommand(
                        "thermostat 'mode' must be a string".to_string(),
                    ))
                }
            };
            if target.is_none() && mode.is_none() {
                return Err(ProjectionError::UnsupportedCommand(
                    "thermostat command requires 'target_celsius' and/or 'mode'".to_string(),
                ));
            }
            let mut records = Vec::new();
            if let Some(system_mode) = mode {
                records.push(AttributeRecord {
                    id: THERMOSTAT_ATTR_SYSTEM_MODE,
                    value: ZclValue::Enum8(system_mode.to_u8()),
                });
            }
            if let Some(celsius) = target {
                if !(MIN_SETPOINT_CELSIUS..=MAX_SETPOINT_CELSIUS).contains(&celsius) {
                    return Err(ProjectionError::UnsupportedCommand(format!(
                        "target_celsius must be within {MIN_SETPOINT_CELSIUS}..={MAX_SETPOINT_CELSIUS}"
                    )));
                }
                let raw = (celsius * 100.0).round() as i16;
                let centi = Centidegrees::new(raw)
                    .map_err(|err| ProjectionError::UnsupportedCommand(err.to_string()))?;
                let attr_id = match mode.or(cached_mode) {
                    Some(SystemMode::Cool | SystemMode::Precooling) => {
                        THERMOSTAT_ATTR_OCCUPIED_COOLING_SETPOINT
                    }
                    _ => THERMOSTAT_ATTR_OCCUPIED_HEATING_SETPOINT,
                };
                records.push(AttributeRecord {
                    id: attr_id,
                    value: ZclValue::Int16(centi.get()),
                });
            }
            Ok(vec![NativeZclAction::WriteAttributes {
                cluster: clusters::THERMOSTAT,
                records,
            }])
        }
        other => Err(ProjectionError::UnsupportedCommand(format!(
            "capability '{}' cannot be commanded",
            other.key_segment()
        ))),
    }
}

/// Converts a Wrath cover fraction (`0.0` closed .. `1.0` open) into ZCL Window Covering
/// closed percentage (`0` open .. `100` closed).
fn fraction_to_zcl_closed_percent(what: &str, fraction: f64) -> Result<Percent, ProjectionError> {
    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
        return Err(ProjectionError::UnsupportedCommand(format!(
            "{what} must be a finite number within 0.0..=1.0"
        )));
    }
    let open_pct = (fraction * 100.0).round().clamp(0.0, 100.0) as u8;
    let closed_pct = 100u8.saturating_sub(open_pct);
    Percent::new(closed_pct).map_err(|err| ProjectionError::UnsupportedCommand(err.to_string()))
}

fn parse_thermostat_mode(raw: &str) -> Result<SystemMode, ProjectionError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(SystemMode::Off),
        "auto" => Ok(SystemMode::Auto),
        "cool" | "cooling" => Ok(SystemMode::Cool),
        "heat" | "heating" => Ok(SystemMode::Heat),
        "fan_only" | "fan only" => Ok(SystemMode::FanOnly),
        "dry" => Ok(SystemMode::Dry),
        other => Err(ProjectionError::UnsupportedCommand(format!(
            "unsupported thermostat mode '{other}'"
        ))),
    }
}

fn thermostat_mode_word(mode: SystemMode) -> &'static str {
    match mode {
        SystemMode::Off | SystemMode::Sleep => "off",
        SystemMode::Auto => "auto",
        SystemMode::Cool | SystemMode::Precooling => "cool",
        SystemMode::Heat | SystemMode::EmergencyHeat => "heat",
        SystemMode::FanOnly => "fan_only",
        SystemMode::Dry => "dry",
    }
}

fn thermostat_running_action(bits: u16) -> &'static str {
    // ZCL Thermostat Running State bitmap (0x0029):
    // bit 0/3: Heat 1st/2nd stage; bit 1/4: Cool 1st/2nd stage; bit 2/5/6: Fan 1st/2nd/3rd stage.
    if bits & 0x0009 != 0 {
        "heating"
    } else if bits & 0x0012 != 0 {
        "cooling"
    } else if bits & 0x0064 != 0 {
        "fan"
    } else {
        "idle"
    }
}

#[derive(Debug, Default, Clone)]
struct ColorTracker {
    hue: Option<Hue>,
    saturation: Option<Saturation>,
    x: Option<u16>,
    y: Option<u16>,
    prefer_xy: bool,
}

impl ColorTracker {
    fn to_payload(&self) -> Option<Value> {
        if self.prefer_xy {
            if let (Some(x), Some(y)) = (self.x, self.y) {
                let (h, s_pct) =
                    xy_to_hue_saturation(f64::from(x) / 65_536.0, f64::from(y) / 65_536.0);
                return Some(json!({
                    "hue": h,
                    "saturation": round3(s_pct / 100.0),
                }));
            }
        }
        if self.hue.is_some() || self.saturation.is_some() {
            let mut out = Map::new();
            if let Some(hue) = self.hue {
                out.insert(
                    "hue".to_string(),
                    json!(round1(
                        (f64::from(hue.get()) * 360.0 / 254.0).clamp(0.0, 360.0)
                    )),
                );
            }
            if let Some(sat) = self.saturation {
                out.insert(
                    "saturation".to_string(),
                    json!(round3((f64::from(sat.get()) / 254.0).clamp(0.0, 1.0))),
                );
            }
            return Some(Value::Object(out));
        }
        if let (Some(x), Some(y)) = (self.x, self.y) {
            let (h, s_pct) = xy_to_hue_saturation(f64::from(x) / 65_536.0, f64::from(y) / 65_536.0);
            return Some(json!({
                "hue": h,
                "saturation": round3(s_pct / 100.0),
            }));
        }
        None
    }
}

#[derive(Debug, Default, Clone)]
struct CoverTracker {
    lift_percent: Option<Percent>,
    tilt_percent: Option<Percent>,
}

impl CoverTracker {
    fn to_payload(&self) -> Option<Value> {
        if self.lift_percent.is_none() && self.tilt_percent.is_none() {
            return None;
        }
        let mut out = Map::new();
        if let Some(lift) = self.lift_percent {
            // ZCL lift percentage: 0 = fully open, 100 = fully closed.
            // Wrath cover@1 position: 0.0 = fully closed, 1.0 = fully open.
            let open_frac = round3(f64::from(100u8.saturating_sub(lift.get())) / 100.0);
            out.insert("position".to_string(), json!(open_frac));
            let state = match lift.get() {
                0 => "open",
                100 => "closed",
                _ => "stopped",
            };
            out.insert("state".to_string(), json!(state));
        }
        if let Some(tilt) = self.tilt_percent {
            let open_frac = round3(f64::from(100u8.saturating_sub(tilt.get())) / 100.0);
            out.insert("tilt".to_string(), json!(open_frac));
        }
        Some(Value::Object(out))
    }
}

#[derive(Debug, Default, Clone)]
struct ThermostatTracker {
    local_temp: Option<Centidegrees>,
    heating_setpoint: Option<Centidegrees>,
    cooling_setpoint: Option<Centidegrees>,
    system_mode: Option<SystemMode>,
    running_state: Option<u16>,
}

impl ThermostatTracker {
    fn to_payload(&self) -> Option<Value> {
        let mut out = Map::new();
        if let Some(temp) = self.local_temp {
            out.insert(
                "current_celsius".to_string(),
                json!(round2(f64::from(temp.get()) / 100.0)),
            );
        }
        let target = match self.system_mode {
            Some(SystemMode::Cool | SystemMode::Precooling) => {
                self.cooling_setpoint.or(self.heating_setpoint)
            }
            _ => self.heating_setpoint.or(self.cooling_setpoint),
        };
        if let Some(target) = target {
            out.insert(
                "target_celsius".to_string(),
                json!(round2(f64::from(target.get()) / 100.0)),
            );
        }
        if let Some(mode) = self.system_mode {
            out.insert("mode".to_string(), json!(thermostat_mode_word(mode)));
        }
        if let Some(bits) = self.running_state {
            out.insert(
                "hvac_action".to_string(),
                json!(thermostat_running_action(bits)),
            );
        }
        if out.is_empty() {
            None
        } else {
            Some(Value::Object(out))
        }
    }
}

#[derive(Debug, Clone)]
struct TrackedDevice {
    slug: String,
    node: UnicastAddr,
    endpoints: Vec<SimpleDescriptor>,
    capabilities: BTreeMap<ZigbeeCapability, EndpointId>,
    ias_endpoint: Option<EndpointId>,
    ias_zone_type: Option<ZoneType>,
    ias_zone_status: Option<ZoneStatus>,
    color: ColorTracker,
    cover: CoverTracker,
    thermostat: ThermostatTracker,
    availability: DeviceAvailability,
}

impl TrackedDevice {
    fn new(eui64: Eui64, node: UnicastAddr) -> Self {
        Self {
            slug: device_slug(eui64),
            node,
            endpoints: Vec::new(),
            capabilities: BTreeMap::new(),
            ias_endpoint: None,
            ias_zone_type: None,
            ias_zone_status: None,
            color: ColorTracker::default(),
            cover: CoverTracker::default(),
            thermostat: ThermostatTracker::default(),
            availability: DeviceAvailability::default(),
        }
    }

    fn endpoint_supports_identify(&self, endpoint: EndpointId) -> bool {
        self.endpoints
            .iter()
            .any(|desc| desc.endpoint == endpoint && desc.has_input(clusters::IDENTIFY))
    }
}

/// Pure stateful projector folding [`CoordinatorEvent`]s into Wrath things and deltas, and
/// resolving inbound Wrath bus commands into [`NativeZclAction`]s.
#[derive(Debug, Default)]
pub struct NativeProjector {
    devices: BTreeMap<Eui64, TrackedDevice>,
    by_node: BTreeMap<UnicastAddr, Eui64>,
    by_slug: BTreeMap<String, Eui64>,
    named: BTreeMap<ThingKey, String>,
}

impl NativeProjector {
    /// Creates an empty projector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently tracked devices.
    #[must_use]
    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// The display name of every capability thing, by key.
    #[must_use]
    pub fn display_names(&self) -> &BTreeMap<ThingKey, String> {
        &self.named
    }

    /// Marks a rejected `availability@1` upsert so the device's tracker retries on the next event.
    pub(super) fn note_upsert_failed(&mut self, key: &ThingKey, payload: &Value) {
        let Some(slug) = parse_availability_key(key) else {
            return;
        };
        let Some(status) = AvailabilityStatus::from_payload(payload) else {
            return;
        };
        let Some(eui64) = self.by_slug.get(&slug).copied() else {
            return;
        };
        if let Some(dev) = self.devices.get_mut(&eui64) {
            let _ = dev
                .availability
                .step(AvailabilityEvent::PublishFailed(status));
        }
    }

    /// Folds one [`CoordinatorEvent`] into thing mounts, state deltas, and follow-up ZCL actions.
    pub fn apply_event(&mut self, event: &CoordinatorEvent) -> ProjectedOutput {
        let before = self.shape();
        let mut out = self.apply_event_inner(event);
        let reshaped = matches!(
            event,
            CoordinatorEvent::DeviceInterviewed { .. } | CoordinatorEvent::DeviceLeft { .. }
        );
        if reshaped || self.shape() != before {
            self.refresh_names(&mut out);
        }
        out
    }

    /// How many devices and capability things are tracked; names only change with it.
    fn shape(&self) -> (usize, usize) {
        let things = self.devices.values().map(|dev| dev.capabilities.len()).sum();
        (self.devices.len(), things)
    }

    /// Recomputes every display name and reports the ones that are new or changed.
    fn refresh_names(&mut self, out: &mut ProjectedOutput) {
        let mut requests = Vec::new();
        for dev in self.devices.values() {
            let base = native_device_name(&dev.slug);
            let several = dev.capabilities.len() > 1;
            for &capability in dev.capabilities.keys() {
                let Ok(key) = capability_key(&dev.slug, capability) else {
                    continue;
                };
                requests.push(DisplayNameRequest {
                    key,
                    base: base.clone(),
                    capability,
                    several,
                    short_tag: None,
                    unique_tag: dev.slug.clone(),
                });
            }
        }
        let names = assign_display_names(&requests);
        self.named.retain(|key, _| names.contains_key(key));
        for (key, name) in names {
            if self.named.get(&key) != Some(&name) {
                self.named.insert(key.clone(), name.clone());
                out.names.push((key, name));
            }
        }
    }

    fn apply_event_inner(&mut self, event: &CoordinatorEvent) -> ProjectedOutput {
        let mut out = ProjectedOutput::default();
        match event {
            CoordinatorEvent::DeviceJoined { eui64, node, .. }
            | CoordinatorEvent::DeviceAnnounced { eui64, node } => {
                self.upsert_device(*eui64, *node);
                self.step_availability(*eui64, AvailabilityEvent::Announced, &mut out);
            }
            CoordinatorEvent::DeviceInterviewed {
                eui64,
                node,
                endpoints,
            } => {
                let slug = self.upsert_device(*eui64, *node);
                let ias_ep = endpoints
                    .iter()
                    .find(|desc| desc.has_input(clusters::IAS_ZONE))
                    .map(|desc| desc.endpoint);
                let mut dropped_switch = false;
                let caps_with_identify: Vec<(ZigbeeCapability, bool)> =
                    if let Some(dev) = self.devices.get_mut(eui64) {
                        dev.endpoints = endpoints.clone();
                        dev.ias_endpoint = ias_ep;
                        let had_switch = dev.capabilities.contains_key(&ZigbeeCapability::Switch);
                        dev.capabilities =
                            capabilities_from_endpoints(endpoints, dev.ias_zone_type);
                        dropped_switch = had_switch
                            && has_barrier(&dev.capabilities)
                            && !dev.capabilities.contains_key(&ZigbeeCapability::Switch);
                        dev.capabilities
                            .iter()
                            .map(|(&cap, &ep)| (cap, dev.endpoint_supports_identify(ep)))
                            .collect()
                    } else {
                        Vec::new()
                    };
                self.step_availability(*eui64, AvailabilityEvent::Announced, &mut out);
                if dropped_switch {
                    push_switch_removal(&slug, &mut out);
                }
                for (cap, identifiable) in caps_with_identify {
                    if let Some(thing) = projected_thing(&slug, cap, identifiable) {
                        out.mounts.push(thing);
                    }
                }
                if let Some(ep) = ias_ep {
                    out.follow_up_reads.push((
                        *node,
                        ep,
                        clusters::IAS_ZONE,
                        vec![IAS_ATTR_ZONE_TYPE, IAS_ATTR_ZONE_STATUS],
                    ));
                }
            }
            CoordinatorEvent::DeviceLeft { eui64, .. } => {
                if let Some(mut dev) = self.devices.remove(eui64) {
                    self.by_node.remove(&dev.node);
                    self.by_slug.remove(&dev.slug);
                    for capability in dev.capabilities.keys() {
                        if let Ok(key) = capability_key(&dev.slug, *capability) {
                            out.deltas.push(ThingDelta::Remove { key });
                        }
                    }
                    let effect = dev.availability.step(AvailabilityEvent::Left);
                    apply_availability(&dev.slug, effect, &mut out);
                }
            }
            CoordinatorEvent::NetworkDown => {
                for dev in self.devices.values_mut() {
                    let effect = dev.availability.step(AvailabilityEvent::NetworkDown);
                    apply_availability(&dev.slug, effect, &mut out);
                }
            }
            CoordinatorEvent::NetworkUp { .. } => {
                for dev in self.devices.values_mut() {
                    let effect = dev.availability.step(AvailabilityEvent::NetworkUp);
                    apply_availability(&dev.slug, effect, &mut out);
                }
            }
            CoordinatorEvent::AttributeReport {
                node,
                eui64,
                endpoint,
                cluster,
                attributes,
            } => {
                self.project_attribute_batch(
                    *node, *eui64, *endpoint, *cluster, attributes, &mut out,
                );
            }
            CoordinatorEvent::ReadAttributesResponse {
                node,
                eui64,
                endpoint,
                cluster,
                results,
            } => {
                let records: Vec<AttributeRecord> = results
                    .iter()
                    .filter_map(|res| match res {
                        ReadAttributeResult::Value(rec) => Some(rec.clone()),
                        ReadAttributeResult::Failed { .. } => None,
                    })
                    .collect();
                if !records.is_empty() {
                    self.project_attribute_batch(
                        *node, *eui64, *endpoint, *cluster, &records, &mut out,
                    );
                } else if !results.is_empty() {
                    self.mark_heard(*node, *eui64, &mut out);
                }
            }
            CoordinatorEvent::ZclReceived {
                node,
                eui64,
                endpoint,
                cluster,
                frame,
            } => {
                self.mark_heard(*node, *eui64, &mut out);
                if *cluster == clusters::IAS_ZONE
                    && frame.header.frame_type == FrameType::ClusterSpecific
                {
                    if let Ok(notification) =
                        ClusterNotification::decode(*cluster, frame.header.command, &frame.payload)
                    {
                        self.handle_ias_notification(
                            *node,
                            *eui64,
                            *endpoint,
                            notification,
                            &mut out,
                        );
                    }
                }
            }
            CoordinatorEvent::NcpVersion { .. }
            | CoordinatorEvent::StackStatus(_)
            | CoordinatorEvent::PermitJoinChanged(_)
            | CoordinatorEvent::JoinDenied { .. }
            | CoordinatorEvent::DeviceTableFull { .. }
            | CoordinatorEvent::InterviewFailed { .. }
            | CoordinatorEvent::SendFailed { .. }
            | CoordinatorEvent::CommandFailed { .. }
            | CoordinatorEvent::Failed(_) => {}
        }
        out
    }

    /// Returns whether the thing at `key` lives on an endpoint advertising ZCL Identify (`0x0003`).
    #[must_use]
    pub fn is_key_identifiable(&self, key: &ThingKey) -> bool {
        let Some((slug, capability)) = parse_capability_key(key) else {
            return false;
        };
        let Some(eui64) = self.by_slug.get(&slug) else {
            return false;
        };
        let Some(device) = self.devices.get(eui64) else {
            return false;
        };
        device
            .capabilities
            .get(&capability)
            .is_some_and(|&ep| device.endpoint_supports_identify(ep))
    }

    /// Resolves one inbound Wrath bus command into ZCL wire actions.
    ///
    /// Takes `&self` and produces no state deltas, guaranteeing commands (especially for
    /// `SafetyClass::Critical` locks and covers) never emit optimistic state.
    pub fn resolve_command(
        &self,
        key: &ThingKey,
        schema: &SchemaTag,
        payload: &Value,
    ) -> Result<ResolvedCommand, ProjectionError> {
        let is_identify = schema.as_str() == IDENTIFY_REQUEST_SCHEMA;
        let (slug, capability) = parse_capability_key(key).ok_or_else(|| {
            ProjectionError::UnknownThing(format!("thing '{key}' is not a commandable capability"))
        })?;
        if !is_identify {
            if !capability.is_commandable() {
                return Err(ProjectionError::UnsupportedCommand(format!(
                    "capability '{}' is read-only",
                    capability.key_segment()
                )));
            }
            if schema.as_str() != capability.schema_tag() {
                return Err(ProjectionError::UnsupportedCommand(format!(
                    "capability '{}' expects schema '{}', got '{}'",
                    capability.key_segment(),
                    capability.schema_tag(),
                    schema.as_str()
                )));
            }
        }
        let eui64 = self.by_slug.get(&slug).copied().ok_or_else(|| {
            ProjectionError::UnknownThing(format!("device '{slug}' is not joined"))
        })?;
        let device = self.devices.get(&eui64).ok_or_else(|| {
            ProjectionError::UnknownThing(format!("device '{slug}' is not tracked"))
        })?;
        let endpoint = device
            .capabilities
            .get(&capability)
            .copied()
            .ok_or_else(|| {
                ProjectionError::UnknownThing(format!(
                    "device '{slug}' does not expose capability '{}'",
                    capability.key_segment()
                ))
            })?;
        let actions = if is_identify {
            if !device.endpoint_supports_identify(endpoint) {
                return Err(ProjectionError::UnsupportedCommand(format!(
                    "device '{slug}' endpoint {} does not support ZCL Identify (0x0003)",
                    endpoint.get()
                )));
            }
            encode_identify_command(payload)?
        } else {
            encode_capability_command(capability, payload, device.thermostat.system_mode)?
        };
        Ok(ResolvedCommand {
            eui64,
            node: device.node,
            endpoint,
            capability,
            actions,
        })
    }

    fn upsert_device(&mut self, eui64: Eui64, node: UnicastAddr) -> String {
        if let Some(dev) = self.devices.get_mut(&eui64) {
            if dev.node != node {
                let old = dev.node;
                dev.node = node;
                self.by_node.remove(&old);
            }
            self.by_node.insert(node, eui64);
            return dev.slug.clone();
        }
        let dev = TrackedDevice::new(eui64, node);
        let slug = dev.slug.clone();
        self.by_node.insert(node, eui64);
        self.by_slug.insert(slug.clone(), eui64);
        self.devices.insert(eui64, dev);
        slug
    }

    fn resolve_eui64(&mut self, node: UnicastAddr, hint: Option<Eui64>) -> Option<Eui64> {
        if let Some(eui64) = self.by_node.get(&node).copied() {
            return Some(eui64);
        }
        if let Some(eui64) = hint {
            self.upsert_device(eui64, node);
            return Some(eui64);
        }
        None
    }

    fn step_availability(
        &mut self,
        eui64: Eui64,
        event: AvailabilityEvent,
        out: &mut ProjectedOutput,
    ) {
        if let Some(dev) = self.devices.get_mut(&eui64) {
            let effect = dev.availability.step(event);
            apply_availability(&dev.slug, effect, out);
        }
    }

    fn mark_heard(&mut self, node: UnicastAddr, hint: Option<Eui64>, out: &mut ProjectedOutput) {
        let eui64 = self
            .by_node
            .get(&node)
            .copied()
            .or_else(|| hint.filter(|eui| self.devices.contains_key(eui)));
        if let Some(eui64) = eui64 {
            self.step_availability(eui64, AvailabilityEvent::Heard, out);
        }
    }

    fn handle_ias_notification(
        &mut self,
        node: UnicastAddr,
        eui64_hint: Option<Eui64>,
        endpoint: EndpointId,
        notification: ClusterNotification,
        out: &mut ProjectedOutput,
    ) {
        let Some(eui64) = self.resolve_eui64(node, eui64_hint) else {
            return;
        };
        self.step_availability(eui64, AvailabilityEvent::Heard, out);
        match notification {
            ClusterNotification::ZoneEnrollRequest { zone_type, .. } => {
                if let Some(dev) = self.devices.get_mut(&eui64) {
                    dev.ias_endpoint = Some(endpoint);
                    dev.ias_zone_type = Some(zone_type);
                    if let Some(cap) = ias_zone_capability(zone_type) {
                        dev.capabilities.insert(cap, endpoint);
                        let identifiable = dev.endpoint_supports_identify(endpoint);
                        if let Some(thing) = projected_thing(&dev.slug, cap, identifiable) {
                            out.mounts.push(thing);
                        }
                        if let Some(status) = dev.ias_zone_status {
                            push_ias_reading(&dev.slug, zone_type, status, out);
                        }
                    }
                }
                out.follow_up_commands.push((
                    node,
                    endpoint,
                    ClusterCommand::IasZone(IasZoneCommand::EnrollResponse {
                        code: EnrollResponseCode::Success,
                        zone_id: 1,
                    }),
                ));
            }
            ClusterNotification::ZoneStatusChange { status, .. } => {
                if let Some(dev) = self.devices.get_mut(&eui64) {
                    dev.ias_endpoint = Some(endpoint);
                    dev.ias_zone_status = Some(status);
                    if let Some(zone_type) = dev.ias_zone_type {
                        push_ias_reading(&dev.slug, zone_type, status, out);
                    }
                }
            }
            ClusterNotification::LockResponse { .. } => {
                // Deliberately ignored for state emission: lock@1 is SafetyClass::Critical and
                // only emits from a confirmed DoorLock LockState attribute report.
            }
        }
    }

    fn project_attribute_batch(
        &mut self,
        node: UnicastAddr,
        eui64_hint: Option<Eui64>,
        endpoint: EndpointId,
        cluster: ClusterId,
        records: &[AttributeRecord],
        out: &mut ProjectedOutput,
    ) {
        let Some(eui64) = self.resolve_eui64(node, eui64_hint) else {
            return;
        };
        let Some(dev) = self.devices.get_mut(&eui64) else {
            return;
        };
        let avail = dev.availability.step(AvailabilityEvent::Heard);
        apply_availability(&dev.slug, avail, out);

        let mut color_changed = false;
        let mut cover_changed = false;
        let mut thermostat_changed = false;
        let mut ias_changed = false;

        for record in records {
            let Ok(Some(attr)) = decode_attribute(cluster, record) else {
                continue;
            };
            match attr {
                // A lock or cover never gets a Standard switch, even if it reports On/Off.
                Attribute::OnOff(_) if has_barrier(&dev.capabilities) => {}
                Attribute::OnOff(on) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Switch)
                        .or_insert(endpoint);
                    push_capability_upsert(
                        &dev.slug,
                        ZigbeeCapability::Switch,
                        json!({ "on": on }),
                        out,
                    );
                }
                Attribute::CurrentLevel(Some(level)) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Brightness)
                        .or_insert(endpoint);
                    let normalized =
                        round3((f64::from(level.get()) / MAX_BRIGHTNESS_RAW).clamp(0.0, 1.0));
                    push_capability_upsert(
                        &dev.slug,
                        ZigbeeCapability::Brightness,
                        json!({ "level": normalized }),
                        out,
                    );
                }
                Attribute::Color(color_attr) => match color_attr {
                    ColorAttribute::CurrentHue(h) => {
                        dev.capabilities
                            .entry(ZigbeeCapability::Color)
                            .or_insert(endpoint);
                        dev.color.hue = Some(h);
                        dev.color.prefer_xy = false;
                        color_changed = true;
                    }
                    ColorAttribute::CurrentSaturation(s) => {
                        dev.capabilities
                            .entry(ZigbeeCapability::Color)
                            .or_insert(endpoint);
                        dev.color.saturation = Some(s);
                        dev.color.prefer_xy = false;
                        color_changed = true;
                    }
                    ColorAttribute::CurrentX(x) => {
                        dev.capabilities
                            .entry(ZigbeeCapability::Color)
                            .or_insert(endpoint);
                        dev.color.x = Some(x);
                        dev.color.prefer_xy = true;
                        color_changed = true;
                    }
                    ColorAttribute::CurrentY(y) => {
                        dev.capabilities
                            .entry(ZigbeeCapability::Color)
                            .or_insert(endpoint);
                        dev.color.y = Some(y);
                        dev.color.prefer_xy = true;
                        color_changed = true;
                    }
                    ColorAttribute::ColorTemperature(Some(mireds)) => {
                        let m = mireds.get();
                        if (MIN_MIREDS as u16..=MAX_MIREDS as u16).contains(&m) {
                            dev.capabilities
                                .entry(ZigbeeCapability::ColorTemp)
                                .or_insert(endpoint);
                            let kelvin = (1_000_000.0 / f64::from(m)).round() as u32;
                            push_capability_upsert(
                                &dev.slug,
                                ZigbeeCapability::ColorTemp,
                                json!({ "kelvin": kelvin, "mireds": m }),
                                out,
                            );
                        }
                    }
                    ColorAttribute::ColorTemperature(None) | ColorAttribute::ColorMode(_) => {}
                },
                Attribute::DoorLock(DoorLockAttribute::LockState(lock_state)) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Lock)
                        .or_insert(endpoint);
                    if let Some(payload) = project_lock_state(lock_state) {
                        push_capability_upsert(&dev.slug, ZigbeeCapability::Lock, payload, out);
                    }
                }
                Attribute::DoorLock(_) => {}
                Attribute::WindowCovering(wc_attr) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Cover)
                        .or_insert(endpoint);
                    match wc_attr {
                        WindowCoveringAttribute::LiftPercent(Some(p)) => {
                            dev.cover.lift_percent = Some(p);
                            cover_changed = true;
                        }
                        WindowCoveringAttribute::TiltPercent(Some(p)) => {
                            dev.cover.tilt_percent = Some(p);
                            cover_changed = true;
                        }
                        WindowCoveringAttribute::LiftPercent(None)
                        | WindowCoveringAttribute::TiltPercent(None) => {}
                    }
                }
                Attribute::Thermostat(t_attr) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Thermostat)
                        .or_insert(endpoint);
                    match t_attr {
                        ThermostatAttribute::LocalTemperature(Some(t)) => {
                            dev.thermostat.local_temp = Some(t);
                            thermostat_changed = true;
                        }
                        ThermostatAttribute::LocalTemperature(None) => {}
                        ThermostatAttribute::OccupiedCoolingSetpoint(c) => {
                            dev.thermostat.cooling_setpoint = Some(c);
                            thermostat_changed = true;
                        }
                        ThermostatAttribute::OccupiedHeatingSetpoint(h) => {
                            dev.thermostat.heating_setpoint = Some(h);
                            thermostat_changed = true;
                        }
                        ThermostatAttribute::SystemMode(m) => {
                            dev.thermostat.system_mode = Some(m);
                            thermostat_changed = true;
                        }
                        ThermostatAttribute::RunningState(bits) => {
                            dev.thermostat.running_state = Some(bits);
                            thermostat_changed = true;
                        }
                    }
                }
                Attribute::Temperature(Some(centi)) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Temperature)
                        .or_insert(endpoint);
                    push_capability_upsert(
                        &dev.slug,
                        ZigbeeCapability::Temperature,
                        json!({ "celsius": round2(f64::from(centi.get()) / 100.0) }),
                        out,
                    );
                }
                Attribute::Humidity(Some(h)) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Humidity)
                        .or_insert(endpoint);
                    push_capability_upsert(
                        &dev.slug,
                        ZigbeeCapability::Humidity,
                        json!({ "percent": round2(f64::from(h.get()) / 100.0) }),
                        out,
                    );
                }
                Attribute::Illuminance(Some(illum)) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Illuminance)
                        .or_insert(endpoint);
                    let lux = round1(illum.lux().max(0.0));
                    push_capability_upsert(
                        &dev.slug,
                        ZigbeeCapability::Illuminance,
                        json!({ "lux": lux }),
                        out,
                    );
                }
                Attribute::Occupancy(OccupancyAttribute::Occupied(occupied)) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Occupancy)
                        .or_insert(endpoint);
                    push_capability_upsert(
                        &dev.slug,
                        ZigbeeCapability::Occupancy,
                        json!({ "occupied": occupied }),
                        out,
                    );
                }
                Attribute::Power(PowerAttribute::BatteryPercentage(Some(half_pct))) => {
                    dev.capabilities
                        .entry(ZigbeeCapability::Battery)
                        .or_insert(endpoint);
                    let level = f64::from(half_pct.get()) / 2.0;
                    let low = level <= LOW_BATTERY_PERCENT;
                    push_capability_upsert(
                        &dev.slug,
                        ZigbeeCapability::Battery,
                        json!({ "level": level, "low": low }),
                        out,
                    );
                }
                Attribute::IasZone(ias_attr) => match ias_attr {
                    IasZoneAttribute::ZoneType(zt) => {
                        dev.ias_endpoint = Some(endpoint);
                        dev.ias_zone_type = Some(zt);
                        if let Some(cap) = ias_zone_capability(zt) {
                            dev.capabilities.insert(cap, endpoint);
                            let identifiable = dev.endpoint_supports_identify(endpoint);
                            if let Some(thing) = projected_thing(&dev.slug, cap, identifiable) {
                                out.mounts.push(thing);
                            }
                        }
                        if dev.ias_zone_status.is_some() {
                            ias_changed = true;
                        }
                    }
                    IasZoneAttribute::ZoneStatus(zs) => {
                        dev.ias_endpoint = Some(endpoint);
                        dev.ias_zone_status = Some(zs);
                        ias_changed = true;
                    }
                    IasZoneAttribute::ZoneState(_)
                    | IasZoneAttribute::CieAddress(_)
                    | IasZoneAttribute::ZoneId(_) => {}
                },
                Attribute::Basic(_)
                | Attribute::Power(PowerAttribute::BatteryVoltageMillivolts(_))
                | Attribute::Power(PowerAttribute::BatteryPercentage(None))
                | Attribute::CurrentLevel(None)
                | Attribute::Temperature(None)
                | Attribute::Humidity(None)
                | Attribute::Illuminance(None)
                | Attribute::Occupancy(OccupancyAttribute::SensorType(_)) => {}
            }
        }

        if strip_barrier_switch(&mut dev.capabilities) {
            push_switch_removal(&dev.slug, out);
        }
        if color_changed {
            if let Some(payload) = dev.color.to_payload() {
                push_capability_upsert(&dev.slug, ZigbeeCapability::Color, payload, out);
            }
        }
        if cover_changed {
            if let Some(payload) = dev.cover.to_payload() {
                push_capability_upsert(&dev.slug, ZigbeeCapability::Cover, payload, out);
            }
        }
        if thermostat_changed {
            if let Some(payload) = dev.thermostat.to_payload() {
                push_capability_upsert(&dev.slug, ZigbeeCapability::Thermostat, payload, out);
            }
        }
        if ias_changed {
            if let (Some(zt), Some(zs)) = (dev.ias_zone_type, dev.ias_zone_status) {
                push_ias_reading(&dev.slug, zt, zs, out);
            }
        }
    }
}

fn project_lock_state(state: LockState) -> Option<Value> {
    match state {
        LockState::Locked => Some(json!({ "locked": true, "state": "locked" })),
        LockState::Unlocked => Some(json!({ "locked": false, "state": "unlocked" })),
        LockState::NotFullyLocked => Some(json!({ "locked": false, "state": "not_fully_locked" })),
        // Never guess an undefined bolt position.
        LockState::Undefined => None,
    }
}

fn push_ias_reading(
    slug: &str,
    zone_type: ZoneType,
    status: ZoneStatus,
    out: &mut ProjectedOutput,
) {
    let Some(reading) = status.reading(zone_type) else {
        return;
    };
    match reading {
        IasReading::Contact { open } => {
            push_capability_upsert(
                slug,
                ZigbeeCapability::Contact,
                json!({ "open": open, "contact": !open }),
                out,
            );
        }
        IasReading::Motion { detected } => {
            push_capability_upsert(
                slug,
                ZigbeeCapability::Motion,
                json!({ "detected": detected }),
                out,
            );
        }
        IasReading::Leak { detected } => {
            push_capability_upsert(
                slug,
                ZigbeeCapability::Leak,
                json!({ "detected": detected }),
                out,
            );
        }
        IasReading::Smoke { detected } => {
            push_capability_upsert(
                slug,
                ZigbeeCapability::Smoke,
                json!({ "detected": detected }),
                out,
            );
        }
        IasReading::CarbonMonoxide { detected } => {
            push_capability_upsert(
                slug,
                ZigbeeCapability::Co,
                json!({ "detected": detected }),
                out,
            );
        }
        IasReading::Vibration { .. } => {}
    }
}

fn projected_thing(
    slug: &str,
    capability: ZigbeeCapability,
    identifiable: bool,
) -> Option<ProjectedThing> {
    let key = capability_key(slug, capability).ok()?;
    let schema = SchemaTag::new(capability.schema_tag()).ok()?;
    Some(ProjectedThing {
        key,
        schema,
        commandable: capability.is_commandable(),
        identifiable,
        critical: capability.is_critical(),
    })
}

/// Retires a switch thing a barrier device must not keep.
fn push_switch_removal(slug: &str, out: &mut ProjectedOutput) {
    if let Ok(key) = capability_key(slug, ZigbeeCapability::Switch) {
        out.deltas.push(ThingDelta::Remove { key });
    }
}


fn push_capability_upsert(
    slug: &str,
    capability: ZigbeeCapability,
    state: Value,
    out: &mut ProjectedOutput,
) {
    let Ok(key) = capability_key(slug, capability) else {
        return;
    };
    let Ok(schema) = SchemaTag::new(capability.schema_tag()) else {
        return;
    };
    out.deltas.push(ThingDelta::Upsert {
        key,
        schemas: vec![schema],
        state,
    });
}

fn required_bool(payload: &Value, name: &str) -> Result<bool, ProjectionError> {
    payload.get(name).and_then(Value::as_bool).ok_or_else(|| {
        ProjectionError::UnsupportedCommand(format!("command requires boolean '{name}'"))
    })
}

fn optional_number(payload: &Value, name: &str) -> Result<Option<f64>, ProjectionError> {
    match payload.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_f64()
            .filter(|v| v.is_finite())
            .map(Some)
            .ok_or_else(|| {
                ProjectionError::UnsupportedCommand(format!("'{name}' must be a finite number"))
            }),
    }
}

fn required_fraction(payload: &Value, name: &str) -> Result<f64, ProjectionError> {
    let v = optional_number(payload, name)?.ok_or_else(|| {
        ProjectionError::UnsupportedCommand(format!("command requires numeric '{name}'"))
    })?;
    if !(0.0..=1.0).contains(&v) {
        return Err(ProjectionError::UnsupportedCommand(format!(
            "'{name}' must be within 0.0..=1.0"
        )));
    }
    Ok(v)
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn round3(value: f64) -> f64 {
    (value * 1_000.0).round() / 1_000.0
}

#[cfg(test)]
mod tests {
    use wrath_zigbee::ids::ProfileId;

    use super::*;

    fn ep(n: u8) -> EndpointId {
        EndpointId::application(n).expect("app endpoint")
    }

    fn node(n: u16) -> UnicastAddr {
        UnicastAddr::new(n).expect("unicast")
    }

    fn eui(text: &str) -> Eui64 {
        text.parse().expect("eui64")
    }

    fn interview(
        projector: &mut NativeProjector,
        eui64: Eui64,
        addr: UnicastAddr,
        endpoint: EndpointId,
        input_clusters: Vec<ClusterId>,
    ) -> ProjectedOutput {
        projector.apply_event(&CoordinatorEvent::DeviceInterviewed {
            eui64,
            node: addr,
            endpoints: vec![SimpleDescriptor {
                endpoint,
                profile: ProfileId::HOME_AUTOMATION,
                device_id: 0x010D,
                device_version: 1,
                input_clusters,
                output_clusters: Vec::new(),
            }],
        })
    }

    #[test]
    fn maps_every_standard_cluster_to_expected_schemas_and_critical_flags() {
        let mut projector = NativeProjector::new();
        let dev = eui("00:17:88:01:0b:cc:dd:ee");
        let addr = node(0x1234);
        let out = interview(
            &mut projector,
            dev,
            addr,
            ep(1),
            vec![
                clusters::ON_OFF,
                clusters::LEVEL_CONTROL,
                clusters::COLOR_CONTROL,
                clusters::DOOR_LOCK,
                clusters::WINDOW_COVERING,
                clusters::THERMOSTAT,
                clusters::TEMPERATURE_MEASUREMENT,
                clusters::RELATIVE_HUMIDITY,
                clusters::ILLUMINANCE_MEASUREMENT,
                clusters::OCCUPANCY_SENSING,
                clusters::POWER_CONFIGURATION,
            ],
        );

        let schemas: Vec<&str> = out.mounts.iter().map(|m| m.schema.as_str()).collect();
        // A device with a lock or a cover never keeps a Standard switch.
        assert!(!schemas.contains(&"switch@1"), "{schemas:?}");
        let light = interview(
            &mut projector,
            eui("00:17:88:01:0b:cc:dd:ef"),
            node(0x1235),
            ep(1),
            vec![clusters::ON_OFF, clusters::LEVEL_CONTROL],
        );
        assert!(light.mounts.iter().any(|m| m.schema.as_str() == "switch@1"));
        for expected in [
            "availability@1",
            "brightness@1",
            "color@1",
            "color_temp@1",
            "lock@1",
            "cover@1",
            "thermostat@1",
            "temperature@1",
            "humidity@1",
            "illuminance@1",
            "occupancy@1",
            "battery@1",
        ] {
            assert!(
                schemas.contains(&expected),
                "missing schema {expected} in {schemas:?}"
            );
        }

        for m in &out.mounts {
            let expected_critical = matches!(m.schema.as_str(), "lock@1" | "cover@1");
            assert_eq!(
                m.critical, expected_critical,
                "critical mismatch for {}",
                m.schema
            );
        }
    }

    #[test]
    fn projects_all_attribute_reports_accurately() {
        let mut projector = NativeProjector::new();
        let dev = eui("00:12:4b:00:01:02:03:04");
        let slug = device_slug(dev);
        let addr = node(0x2001);
        interview(
            &mut projector,
            dev,
            addr,
            ep(1),
            vec![
                clusters::ON_OFF,
                clusters::LEVEL_CONTROL,
                clusters::COLOR_CONTROL,
                clusters::DOOR_LOCK,
                clusters::WINDOW_COVERING,
                clusters::THERMOSTAT,
                clusters::TEMPERATURE_MEASUREMENT,
                clusters::RELATIVE_HUMIDITY,
                clusters::ILLUMINANCE_MEASUREMENT,
                clusters::OCCUPANCY_SENSING,
                clusters::POWER_CONFIGURATION,
            ],
        );

        let report =
            |projector: &mut NativeProjector, cluster: ClusterId, attrs: Vec<AttributeRecord>| {
                projector.apply_event(&CoordinatorEvent::AttributeReport {
                    node: addr,
                    eui64: Some(dev),
                    endpoint: ep(1),
                    cluster,
                    attributes: attrs,
                })
            };

        // OnOff on a device with a lock or a cover projects no switch@1 (see
        // `a_barrier_never_keeps_a_standard_switch` for a plain light).
        let out = report(
            &mut projector,
            clusters::ON_OFF,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Bool(Some(true)),
            }],
        );
        assert!(out.deltas.is_empty(), "{:?}", out.deltas);

        // LevelControl -> brightness@1
        let out = report(
            &mut projector,
            clusters::LEVEL_CONTROL,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Uint8(127),
            }],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/brightness")).expect("key"),
                schemas: vec![SchemaTag::new("brightness@1").expect("tag")],
                state: json!({ "level": 0.5 }),
            }
        );

        // ColorControl -> color@1 + color_temp@1
        let out = report(
            &mut projector,
            clusters::COLOR_CONTROL,
            vec![
                AttributeRecord {
                    id: AttributeId::new(0x0000),
                    value: ZclValue::Uint8(127),
                },
                AttributeRecord {
                    id: AttributeId::new(0x0001),
                    value: ZclValue::Uint8(254),
                },
                AttributeRecord {
                    id: AttributeId::new(0x0007),
                    value: ZclValue::Uint16(250),
                },
            ],
        );
        assert_eq!(out.deltas.len(), 2);
        assert!(out.deltas.contains(&ThingDelta::Upsert {
            key: ThingKey::new(format!("{slug}/color-temp")).expect("key"),
            schemas: vec![SchemaTag::new("color_temp@1").expect("tag")],
            state: json!({ "kelvin": 4000, "mireds": 250 }),
        }));
        assert!(out.deltas.contains(&ThingDelta::Upsert {
            key: ThingKey::new(format!("{slug}/color")).expect("key"),
            schemas: vec![SchemaTag::new("color@1").expect("tag")],
            state: json!({ "hue": 180.0, "saturation": 1.0 }),
        }));

        // DoorLock -> lock@1
        let out = report(
            &mut projector,
            clusters::DOOR_LOCK,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Enum8(1),
            }],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/lock")).expect("key"),
                schemas: vec![SchemaTag::new("lock@1").expect("tag")],
                state: json!({ "locked": true, "state": "locked" }),
            }
        );

        // WindowCovering -> cover@1 (ZCL 25% closed = 0.75 open)
        let out = report(
            &mut projector,
            clusters::WINDOW_COVERING,
            vec![AttributeRecord {
                id: AttributeId::new(0x0008),
                value: ZclValue::Uint8(25),
            }],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/cover")).expect("key"),
                schemas: vec![SchemaTag::new("cover@1").expect("tag")],
                state: json!({ "position": 0.75, "state": "stopped" }),
            }
        );

        // Thermostat -> thermostat@1
        let out = report(
            &mut projector,
            clusters::THERMOSTAT,
            vec![
                AttributeRecord {
                    id: AttributeId::new(0x0000),
                    value: ZclValue::Int16(2050),
                },
                AttributeRecord {
                    id: AttributeId::new(0x0012),
                    value: ZclValue::Int16(2200),
                },
                AttributeRecord {
                    id: AttributeId::new(0x001C),
                    value: ZclValue::Enum8(4),
                },
                AttributeRecord {
                    id: AttributeId::new(0x0029),
                    value: ZclValue::Bitmap16(0x0001),
                },
            ],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/thermostat")).expect("key"),
                schemas: vec![SchemaTag::new("thermostat@1").expect("tag")],
                state: json!({
                    "current_celsius": 20.5,
                    "target_celsius": 22.0,
                    "mode": "heat",
                    "hvac_action": "heating",
                }),
            }
        );

        // Temperature, Humidity, Illuminance, Occupancy, Battery
        let out = report(
            &mut projector,
            clusters::TEMPERATURE_MEASUREMENT,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Int16(2150),
            }],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/temperature")).expect("key"),
                schemas: vec![SchemaTag::new("temperature@1").expect("tag")],
                state: json!({ "celsius": 21.5 }),
            }
        );

        let out = report(
            &mut projector,
            clusters::RELATIVE_HUMIDITY,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Uint16(4850),
            }],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/humidity")).expect("key"),
                schemas: vec![SchemaTag::new("humidity@1").expect("tag")],
                state: json!({ "percent": 48.5 }),
            }
        );

        let out = report(
            &mut projector,
            clusters::ILLUMINANCE_MEASUREMENT,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Uint16(20_001),
            }],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/illuminance")).expect("key"),
                schemas: vec![SchemaTag::new("illuminance@1").expect("tag")],
                state: json!({ "lux": 100.0 }),
            }
        );

        let out = report(
            &mut projector,
            clusters::OCCUPANCY_SENSING,
            vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Bitmap8(0x01),
            }],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/occupancy")).expect("key"),
                schemas: vec![SchemaTag::new("occupancy@1").expect("tag")],
                state: json!({ "occupied": true }),
            }
        );

        let out = report(
            &mut projector,
            clusters::POWER_CONFIGURATION,
            vec![AttributeRecord {
                id: AttributeId::new(0x0021),
                value: ZclValue::Uint8(30),
            }],
        );
        assert_eq!(
            out.deltas[0],
            ThingDelta::Upsert {
                key: ThingKey::new(format!("{slug}/battery")).expect("key"),
                schemas: vec![SchemaTag::new("battery@1").expect("tag")],
                state: json!({ "level": 15.0, "low": true }),
            }
        );
    }

    #[test]
    fn ias_zone_projects_contact_motion_leak_and_smoke() {
        let cases = [
            (
                ZoneType::ContactSwitch,
                "contact",
                "contact@1",
                json!({ "open": true, "contact": false }),
            ),
            (
                ZoneType::Motion,
                "motion",
                "motion@1",
                json!({ "detected": true }),
            ),
            (
                ZoneType::Water,
                "leak",
                "leak@1",
                json!({ "detected": true }),
            ),
            (
                ZoneType::Fire,
                "smoke",
                "smoke@1",
                json!({ "detected": true }),
            ),
        ];
        for (idx, (zone_type, seg, schema, expected)) in cases.into_iter().enumerate() {
            let mut projector = NativeProjector::new();
            let dev = Eui64::new([0x00, 0x15, 0x8d, 0x00, 0x01, 0x02, 0x03, (idx + 1) as u8])
                .expect("eui");
            let slug = device_slug(dev);
            let addr = node(0x3000 + idx as u16);

            let init_out = interview(&mut projector, dev, addr, ep(1), vec![clusters::IAS_ZONE]);
            assert_eq!(init_out.follow_up_reads.len(), 1);

            let enroll_frame = ClusterNotification::ZoneEnrollRequest {
                zone_type,
                manufacturer: 0x1002,
            }
            .to_frame(1);
            let enroll_out = projector.apply_event(&CoordinatorEvent::ZclReceived {
                node: addr,
                eui64: Some(dev),
                endpoint: ep(1),
                cluster: clusters::IAS_ZONE,
                frame: enroll_frame,
            });
            assert_eq!(enroll_out.follow_up_commands.len(), 1);

            let change_frame = ClusterNotification::ZoneStatusChange {
                status: ZoneStatus(0x0001),
                extended: 0,
                zone_id: 1,
                delay: 0,
            }
            .to_frame(2);
            let status_out = projector.apply_event(&CoordinatorEvent::ZclReceived {
                node: addr,
                eui64: Some(dev),
                endpoint: ep(1),
                cluster: clusters::IAS_ZONE,
                frame: change_frame,
            });
            assert_eq!(
                status_out.deltas,
                vec![ThingDelta::Upsert {
                    key: ThingKey::new(format!("{slug}/{seg}")).expect("key"),
                    schemas: vec![SchemaTag::new(schema).expect("tag")],
                    state: expected,
                }]
            );
        }
    }

    #[test]
    fn canonical_color_variants_encode_like_hs_and_mireds() {
        for value in [json!({"hex":"#00ff00"}), json!({"r":0,"g":255,"b":0})] {
            assert_eq!(
                encode_command(ZigbeeCapability::Color, &value).unwrap(),
                encode_command(ZigbeeCapability::Color, &json!({"hue":120,"saturation":1}))
                    .unwrap()
            );
        }
        assert_eq!(
            encode_command(
                ZigbeeCapability::ColorTemp,
                &json!({"mireds":250,"kelvin":5000})
            )
            .unwrap(),
            encode_command(ZigbeeCapability::ColorTemp, &json!({"mireds":250})).unwrap()
        );
    }

    #[test]
    fn encodes_commands_strictly_and_never_emits_optimistic_state() {
        assert_eq!(
            encode_command(ZigbeeCapability::Switch, &json!({ "on": true })).expect("on"),
            vec![NativeZclAction::ClusterCommand(ClusterCommand::OnOff(
                OnOffCommand::On
            ))]
        );
        assert_eq!(
            encode_command(ZigbeeCapability::Lock, &json!({ "locked": false })).expect("unlock"),
            vec![NativeZclAction::ClusterCommand(ClusterCommand::DoorLock(
                DoorLockCommand::Unlock(None)
            ))]
        );
        assert_eq!(
            encode_command(ZigbeeCapability::Cover, &json!({ "position": 0.75 })).expect("cover"),
            vec![NativeZclAction::ClusterCommand(
                ClusterCommand::WindowCovering(WindowCoveringCommand::GoToLiftPercent(
                    Percent::new(25).expect("pct")
                ))
            )]
        );
        assert!(encode_command(ZigbeeCapability::Brightness, &json!({ "level": 1.5 })).is_err());
        assert!(encode_command(
            ZigbeeCapability::ColorTemp,
            &json!({ "kelvin": 2700, "mireds": 370 })
        )
        .is_ok());
        assert!(
            encode_command(ZigbeeCapability::Temperature, &json!({ "celsius": 20.0 })).is_err()
        );
    }

    #[test]
    fn thermostat_routes_cool_and_cached_cool_to_cooling_setpoint() {
        let mut projector = NativeProjector::new();
        let dev = eui("00:12:4b:00:01:02:03:99");
        let addr = node(0x2099);
        let key = ThingKey::new(format!("{}/thermostat", device_slug(dev))).expect("key");
        let tag = SchemaTag::new("thermostat@1").expect("tag");
        interview(&mut projector, dev, addr, ep(1), vec![clusters::THERMOSTAT]);

        let cool = projector
            .resolve_command(&key, &tag, &json!({ "mode": "cool", "target_celsius": 22.0 }))
            .expect("cool cmd");
        assert_eq!(
            cool.actions,
            vec![NativeZclAction::WriteAttributes {
                cluster: clusters::THERMOSTAT,
                records: vec![
                    AttributeRecord {
                        id: THERMOSTAT_ATTR_SYSTEM_MODE,
                        value: ZclValue::Enum8(SystemMode::Cool.to_u8()),
                    },
                    AttributeRecord {
                        id: THERMOSTAT_ATTR_OCCUPIED_COOLING_SETPOINT,
                        value: ZclValue::Int16(2200),
                    },
                ],
            }]
        );

        let heat = projector
            .resolve_command(&key, &tag, &json!({ "mode": "heat", "target_celsius": 20.0 }))
            .expect("heat cmd");
        assert_eq!(
            heat.actions,
            vec![NativeZclAction::WriteAttributes {
                cluster: clusters::THERMOSTAT,
                records: vec![
                    AttributeRecord {
                        id: THERMOSTAT_ATTR_SYSTEM_MODE,
                        value: ZclValue::Enum8(SystemMode::Heat.to_u8()),
                    },
                    AttributeRecord {
                        id: THERMOSTAT_ATTR_OCCUPIED_HEATING_SETPOINT,
                        value: ZclValue::Int16(2000),
                    },
                ],
            }]
        );

        projector.apply_event(&CoordinatorEvent::AttributeReport {
            node: addr,
            eui64: Some(dev),
            endpoint: ep(1),
            cluster: clusters::THERMOSTAT,
            attributes: vec![AttributeRecord {
                id: THERMOSTAT_ATTR_SYSTEM_MODE,
                value: ZclValue::Enum8(SystemMode::Cool.to_u8()),
            }],
        });

        let target_only = projector
            .resolve_command(&key, &tag, &json!({ "target_celsius": 21.5 }))
            .expect("cached cool target cmd");
        assert_eq!(
            target_only.actions,
            vec![NativeZclAction::WriteAttributes {
                cluster: clusters::THERMOSTAT,
                records: vec![AttributeRecord {
                    id: THERMOSTAT_ATTR_OCCUPIED_COOLING_SETPOINT,
                    value: ZclValue::Int16(2150),
                }],
            }]
        );

        let override_heat = projector
            .resolve_command(&key, &tag, &json!({ "mode": "heat", "target_celsius": 20.0 }))
            .expect("override heat cmd");
        assert_eq!(
            override_heat.actions,
            vec![NativeZclAction::WriteAttributes {
                cluster: clusters::THERMOSTAT,
                records: vec![
                    AttributeRecord {
                        id: THERMOSTAT_ATTR_SYSTEM_MODE,
                        value: ZclValue::Enum8(SystemMode::Heat.to_u8()),
                    },
                    AttributeRecord {
                        id: THERMOSTAT_ATTR_OCCUPIED_HEATING_SETPOINT,
                        value: ZclValue::Int16(2000),
                    },
                ],
            }]
        );
    }

    #[test]
    fn identify_projects_only_on_endpoints_with_cluster_0003_and_builds_zcl_frame() {
        assert_eq!(
            encode_identify_command(&json!({})).expect("default 10s"),
            vec![NativeZclAction::ClusterCommand(ClusterCommand::Identify(
                IdentifyCommand::Identify { identify_time: 10 }
            ))]
        );
        assert_eq!(
            encode_identify_command(&json!({ "duration_s": 25 })).expect("explicit 25s"),
            vec![NativeZclAction::ClusterCommand(ClusterCommand::Identify(
                IdentifyCommand::Identify { identify_time: 25 }
            ))]
        );
        for bad in [
            json!(null),
            json!({ "duration_s": 0 }),
            json!({ "duration_s": 61 }),
            json!({ "duration_s": -1 }),
            json!({ "duration_s": 5.5 }),
            json!({ "duration_s": "10" }),
        ] {
            assert!(
                encode_identify_command(&bad).is_err(),
                "expected error for {bad}"
            );
        }

        // Multi-endpoint device: ep1 supports 0x0003 (switch), ep2 does not (temperature).
        let dev_eui = eui("00:17:88:01:0b:cc:dd:ee");
        let slug = device_slug(dev_eui);
        let mut projector = NativeProjector::new();
        let out = projector.apply_event(&CoordinatorEvent::DeviceInterviewed {
            eui64: dev_eui,
            node: node(0x1234),
            endpoints: vec![
                SimpleDescriptor {
                    endpoint: ep(1),
                    profile: ProfileId::HOME_AUTOMATION,
                    device_id: 0x0100,
                    device_version: 1,
                    input_clusters: vec![clusters::BASIC, clusters::IDENTIFY, clusters::ON_OFF],
                    output_clusters: Vec::new(),
                },
                SimpleDescriptor {
                    endpoint: ep(2),
                    profile: ProfileId::HOME_AUTOMATION,
                    device_id: 0x0302,
                    device_version: 1,
                    input_clusters: vec![clusters::BASIC, clusters::TEMPERATURE_MEASUREMENT],
                    output_clusters: Vec::new(),
                },
            ],
        });

        let sw_mount = out
            .mounts
            .iter()
            .find(|m| m.key.as_str() == format!("{slug}/switch"))
            .expect("switch mount");
        assert!(sw_mount.identifiable);
        let temp_mount = out
            .mounts
            .iter()
            .find(|m| m.key.as_str() == format!("{slug}/temperature"))
            .expect("temp mount");
        assert!(!temp_mount.identifiable);

        let sw_key = ThingKey::new(format!("{slug}/switch")).expect("sw key");
        let temp_key = ThingKey::new(format!("{slug}/temperature")).expect("temp key");
        let id_schema = SchemaTag::new(IDENTIFY_REQUEST_SCHEMA).expect("schema");
        assert!(projector.is_key_identifiable(&sw_key));
        assert!(!projector.is_key_identifiable(&temp_key));

        let resolved = projector
            .resolve_command(&sw_key, &id_schema, &json!({ "duration_s": 12 }))
            .expect("resolve identify on ep1");
        assert_eq!(resolved.node, node(0x1234));
        assert_eq!(resolved.endpoint, ep(1));
        assert_eq!(
            resolved.actions,
            vec![NativeZclAction::ClusterCommand(ClusterCommand::Identify(
                IdentifyCommand::Identify { identify_time: 12 }
            ))]
        );

        // Endpoint without 0x0003 is refused cleanly.
        assert!(matches!(
            projector.resolve_command(&temp_key, &id_schema, &json!({ "duration_s": 10 })),
            Err(ProjectionError::UnsupportedCommand(_))
        ));
    }

    fn on_off(projector: &mut NativeProjector, dev: Eui64, addr: UnicastAddr) -> ProjectedOutput {
        projector.apply_event(&CoordinatorEvent::AttributeReport {
            node: addr,
            eui64: Some(dev),
            endpoint: ep(1),
            cluster: clusters::ON_OFF,
            attributes: vec![AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Bool(Some(true)),
            }],
        })
    }

    #[test]
    fn a_barrier_never_keeps_a_standard_switch() {
        // A plain light keeps its switch.
        let mut projector = NativeProjector::new();
        let bulb = eui("00:12:4b:00:00:00:00:01");
        interview(&mut projector, bulb, node(0x0101), ep(1), vec![clusters::ON_OFF]);
        let out = on_off(&mut projector, bulb, node(0x0101));
        assert_eq!(
            out.deltas,
            vec![ThingDelta::Upsert {
                key: ThingKey::new(format!("{}/switch", device_slug(bulb))).expect("key"),
                schemas: vec![SchemaTag::new("switch@1").expect("tag")],
                state: json!({ "on": true }),
            }]
        );

        for barrier in [clusters::DOOR_LOCK, clusters::WINDOW_COVERING] {
            let mut projector = NativeProjector::new();
            let dev = eui("00:12:4b:00:00:00:00:02");
            let addr = node(0x0202);
            let slug = device_slug(dev);
            let switch_key = ThingKey::new(format!("{slug}/switch")).expect("key");

            // Interviewed with On/Off beside the barrier: no switch thing at all.
            let out = interview(&mut projector, dev, addr, ep(1), vec![clusters::ON_OFF, barrier]);
            assert!(!out.mounts.iter().any(|m| m.key == switch_key));
            assert!(out.mounts.iter().any(|m| m.critical));
            let out = on_off(&mut projector, dev, addr);
            assert!(out.deltas.is_empty(), "{:?}", out.deltas);
            let err = projector
                .resolve_command(
                    &switch_key,
                    &SchemaTag::new("switch@1").expect("tag"),
                    &json!({ "on": true }),
                )
                .expect_err("a switch command can never reach a barrier");
            assert_eq!(err.code(), "unknown_thing");

            // On/Off reported before the interview, then the interview finds the barrier: the
            // early switch thing is retired.
            let mut projector = NativeProjector::new();
            projector.apply_event(&CoordinatorEvent::DeviceAnnounced {
                eui64: dev,
                node: addr,
            });
            let early = on_off(&mut projector, dev, addr);
            assert!(early
                .deltas
                .iter()
                .any(|d| matches!(d, ThingDelta::Upsert { key, .. } if *key == switch_key)));
            let out = interview(&mut projector, dev, addr, ep(1), vec![clusters::ON_OFF, barrier]);
            assert!(out
                .deltas
                .contains(&ThingDelta::Remove { key: switch_key.clone() }));
            assert!(projector
                .resolve_command(
                    &switch_key,
                    &SchemaTag::new("switch@1").expect("tag"),
                    &json!({ "on": true }),
                )
                .is_err());
        }
    }

    #[test]
    fn every_native_capability_thing_gets_a_distinct_name() {
        let mut projector = NativeProjector::new();
        let lamp = eui("00:17:88:01:0b:cc:dd:ee");
        let lock = eui("00:17:88:01:0b:cc:aa:bb");
        let sensor = eui("00:17:88:01:0b:00:12:34");
        let out = interview(
            &mut projector,
            lamp,
            node(0x1001),
            ep(1),
            vec![clusters::ON_OFF, clusters::LEVEL_CONTROL],
        );
        let lamp_slug = device_slug(lamp);
        let names: BTreeMap<ThingKey, String> = out.names.into_iter().collect();
        assert_eq!(
            names
                .get(&ThingKey::new(format!("{lamp_slug}/switch")).unwrap())
                .map(String::as_str),
            Some("Zigbee ddee Switch")
        );
        assert_eq!(
            names
                .get(&ThingKey::new(format!("{lamp_slug}/brightness")).unwrap())
                .map(String::as_str),
            Some("Zigbee ddee Brightness")
        );

        let out = interview(&mut projector, lock, node(0x1002), ep(1), vec![clusters::DOOR_LOCK]);
        assert_eq!(
            out.names,
            vec![(
                ThingKey::new(format!("{}/lock", device_slug(lock))).unwrap(),
                "Zigbee aabb".to_string()
            )],
            "a single-thing device is shown by its own name, and only new names are reported"
        );

        interview(
            &mut projector,
            sensor,
            node(0x1003),
            ep(1),
            vec![clusters::TEMPERATURE_MEASUREMENT],
        );
        let shown = projector.display_names();
        let mut lowered: Vec<String> = shown.values().map(|name| name.to_lowercase()).collect();
        lowered.sort_unstable();
        lowered.dedup();
        assert_eq!(lowered.len(), shown.len());
        assert_eq!(shown.len(), 4);

        // An unchanged report names nothing again; a leave forgets the names.
        let out = on_off(&mut projector, lamp, node(0x1001));
        assert!(out.names.is_empty());
        projector.apply_event(&CoordinatorEvent::DeviceLeft {
            eui64: lock,
            node: node(0x1002),
        });
        assert_eq!(projector.display_names().len(), 3);
    }

    fn availability_statuses(out: &ProjectedOutput, dev: Eui64) -> Vec<&str> {
        let key = format!("{}/availability", device_slug(dev));
        out.deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert { key: k, state, .. } if k.as_str() == key => {
                    state.get("status").and_then(Value::as_str)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn network_down_and_up_restore_device_availability_without_churn() {
        let mut projector = NativeProjector::new();
        let bulb = eui("00:12:4b:00:00:00:10:01");
        let sensor = eui("00:12:4b:00:00:00:10:02");

        let joined = projector.apply_event(&CoordinatorEvent::DeviceAnnounced {
            eui64: bulb,
            node: node(0x1101),
        });
        assert_eq!(availability_statuses(&joined, bulb), vec!["up"]);

        // Subsequent interview while already online does not duplicate `up`.
        let interviewed = interview(&mut projector, bulb, node(0x1101), ep(1), vec![clusters::ON_OFF]);
        assert!(availability_statuses(&interviewed, bulb).is_empty());

        let sensor_out = interview(
            &mut projector,
            sensor,
            node(0x1102),
            ep(1),
            vec![clusters::TEMPERATURE_MEASUREMENT],
        );
        assert_eq!(availability_statuses(&sensor_out, sensor), vec!["up"]);

        let down = projector.apply_event(&CoordinatorEvent::NetworkDown);
        assert_eq!(availability_statuses(&down, bulb), vec!["down"]);
        assert_eq!(availability_statuses(&down, sensor), vec!["down"]);

        let dup_down = projector.apply_event(&CoordinatorEvent::NetworkDown);
        assert!(dup_down.deltas.is_empty());

        let up = projector.apply_event(&CoordinatorEvent::NetworkUp { formed: false });
        assert_eq!(availability_statuses(&up, bulb), vec!["up"]);
        assert_eq!(availability_statuses(&up, sensor), vec!["up"]);

        let dup_up = projector.apply_event(&CoordinatorEvent::NetworkUp { formed: false });
        assert!(dup_up.deltas.is_empty());
    }

    #[test]
    fn live_traffic_restores_availability_after_network_down() {
        use wrath_zigbee::zcl::{GlobalCommand, ZclDirection, ZclFrame, ZclStatus};

        let mut projector = NativeProjector::new();
        let dev = eui("00:12:4b:00:00:00:20:01");
        let addr = node(0x2201);
        interview(&mut projector, dev, addr, ep(1), vec![clusters::ON_OFF]);

        // 1. AttributeReport restores `up`.
        projector.apply_event(&CoordinatorEvent::NetworkDown);
        let report = on_off(&mut projector, dev, addr);
        assert_eq!(availability_statuses(&report, dev), vec!["up"]);
        let report2 = on_off(&mut projector, dev, addr);
        assert!(availability_statuses(&report2, dev).is_empty());

        // 2. Empty ReadAttributesResponse does not restore; non-empty (value or failed) does.
        projector.apply_event(&CoordinatorEvent::NetworkDown);
        let empty = projector.apply_event(&CoordinatorEvent::ReadAttributesResponse {
            node: addr,
            eui64: Some(dev),
            endpoint: ep(1),
            cluster: clusters::ON_OFF,
            results: Vec::new(),
        });
        assert!(availability_statuses(&empty, dev).is_empty());

        let failed_read = projector.apply_event(&CoordinatorEvent::ReadAttributesResponse {
            node: addr,
            eui64: Some(dev),
            endpoint: ep(1),
            cluster: clusters::ON_OFF,
            results: vec![ReadAttributeResult::Failed {
                id: AttributeId::new(0x0000),
                status: ZclStatus::FAILURE,
            }],
        });
        assert_eq!(availability_statuses(&failed_read, dev), vec!["up"]);

        projector.apply_event(&CoordinatorEvent::NetworkDown);
        let value_read = projector.apply_event(&CoordinatorEvent::ReadAttributesResponse {
            node: addr,
            eui64: Some(dev),
            endpoint: ep(1),
            cluster: clusters::ON_OFF,
            results: vec![ReadAttributeResult::Value(AttributeRecord {
                id: AttributeId::new(0x0000),
                value: ZclValue::Bool(Some(false)),
            })],
        });
        assert_eq!(availability_statuses(&value_read, dev), vec!["up"]);

        // 3. ZclReceived restores a tracked device without inserting untracked senders.
        projector.apply_event(&CoordinatorEvent::NetworkDown);
        let frame = ZclFrame::global(
            1,
            ZclDirection::ServerToClient,
            &GlobalCommand::ReadAttributes(vec![AttributeId::new(0x0000)]),
        )
        .expect("zcl frame");
        let unknown = eui("00:12:4b:00:00:00:20:ff");
        let unknown_out = projector.apply_event(&CoordinatorEvent::ZclReceived {
            node: node(0x22ff),
            eui64: Some(unknown),
            endpoint: ep(1),
            cluster: clusters::ON_OFF,
            frame: frame.clone(),
        });
        assert!(unknown_out.deltas.is_empty());
        assert_eq!(projector.device_count(), 1);

        let zcl = projector.apply_event(&CoordinatorEvent::ZclReceived {
            node: addr,
            eui64: Some(dev),
            endpoint: ep(1),
            cluster: clusters::ON_OFF,
            frame,
        });
        assert_eq!(availability_statuses(&zcl, dev), vec!["up"]);
    }

    #[test]
    fn device_left_while_suspended_removes_without_duplicate_down_and_rejoin_emits_up() {
        let mut projector = NativeProjector::new();
        let dev = eui("00:12:4b:00:00:00:30:01");
        let addr = node(0x3301);
        let avail_key = ThingKey::new(format!("{}/availability", device_slug(dev))).expect("key");

        interview(&mut projector, dev, addr, ep(1), vec![clusters::ON_OFF]);
        let down = projector.apply_event(&CoordinatorEvent::NetworkDown);
        assert_eq!(availability_statuses(&down, dev), vec!["down"]);

        let left = projector.apply_event(&CoordinatorEvent::DeviceLeft {
            eui64: dev,
            node: addr,
        });
        assert!(availability_statuses(&left, dev).is_empty());
        assert!(left.deltas.contains(&ThingDelta::Remove { key: avail_key }));

        let rejoin = projector.apply_event(&CoordinatorEvent::DeviceAnnounced {
            eui64: dev,
            node: node(0x3302),
        });
        assert_eq!(availability_statuses(&rejoin, dev), vec!["up"]);
    }

    #[test]
    fn failed_availability_publication_retries_on_next_announcement_or_traffic() {
        let mut projector = NativeProjector::new();
        let dev = eui("00:12:4b:00:00:00:40:01");
        let addr = node(0x4401);
        let avail_key = ThingKey::new(format!("{}/availability", device_slug(dev))).expect("key");
        let switch_key = ThingKey::new(format!("{}/switch", device_slug(dev))).expect("key");

        interview(&mut projector, dev, addr, ep(1), vec![clusters::ON_OFF]);
        let down = projector.apply_event(&CoordinatorEvent::NetworkDown);
        assert_eq!(availability_statuses(&down, dev), vec!["down"]);

        let up = projector.apply_event(&CoordinatorEvent::NetworkUp { formed: false });
        assert_eq!(availability_statuses(&up, dev), vec!["up"]);

        // Rejecting recovery causes the next announcement to retry `up`.
        projector.note_upsert_failed(&avail_key, &json!({ "status": "up" }));
        let announced = projector.apply_event(&CoordinatorEvent::DeviceAnnounced {
            eui64: dev,
            node: addr,
        });
        assert_eq!(availability_statuses(&announced, dev), vec!["up"]);

        // Rejecting again causes subsequent live traffic to retry `up`.
        projector.note_upsert_failed(&avail_key, &json!({ "status": "up" }));
        let report = on_off(&mut projector, dev, addr);
        assert_eq!(availability_statuses(&report, dev), vec!["up"]);

        // Non-availability failures and subsequent traffic do not churn `up`.
        projector.note_upsert_failed(&switch_key, &json!({ "status": "up" }));
        let report2 = on_off(&mut projector, dev, addr);
        assert!(availability_statuses(&report2, dev).is_empty());

        // Rejecting `down` makes a subsequent `DeviceLeft` emit `down` before removing.
        let down2 = projector.apply_event(&CoordinatorEvent::NetworkDown);
        assert_eq!(availability_statuses(&down2, dev), vec!["down"]);
        projector.note_upsert_failed(&avail_key, &json!({ "status": "down" }));
        let left = projector.apply_event(&CoordinatorEvent::DeviceLeft {
            eui64: dev,
            node: addr,
        });
        assert_eq!(availability_statuses(&left, dev), vec!["down"]);
        assert!(left.deltas.contains(&ThingDelta::Remove { key: avail_key }));
    }
}
