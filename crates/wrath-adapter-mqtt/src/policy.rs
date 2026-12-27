//! Pure MQTT command-topic policy, critical-entity classification and topic filtering.

use std::collections::BTreeSet;

use wrath_adapter_sdk::wrath_core::SchemaName;

use crate::discovery::{DiscoveryComponent, DiscoveryConfig};

/// Returns `true` if `topic` is a valid concrete MQTT 3.1.1 publish topic (non-empty,
/// no NUL/CR/LF, no `+`/`#` wildcards, and not `$`-prefixed).
pub fn is_valid_concrete_command_topic(topic: &str) -> bool {
    !topic.trim().is_empty()
        && !topic.starts_with('$')
        && !topic
            .bytes()
            .any(|b| matches!(b, b'\0' | b'\r' | b'\n' | b'+' | b'#'))
}

/// Returns `true` if `filter` is a syntactically valid MQTT 3.1.1 topic filter.
///
/// Rejects empty/whitespace-only filters, NUL/CR/LF, `#` not standalone and trailing, and
/// `+` mixed with other characters in a level. Bare `"#"` and `"+"` are accepted only when
/// `allow_bare_wildcard` is `true` (used for denylists, never allowlists).
pub fn is_valid_command_topic_filter(filter: &str, allow_bare_wildcard: bool) -> bool {
    if filter.trim().is_empty()
        || filter
            .bytes()
            .any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
    {
        return false;
    }
    if !allow_bare_wildcard && matches!(filter, "#" | "+") {
        return false;
    }
    let levels: Vec<&str> = filter.split('/').collect();
    for (idx, &level) in levels.iter().enumerate() {
        if level.contains('#') && (level != "#" || idx + 1 != levels.len()) {
            return false;
        }
        if level.contains('+') && level != "+" {
            return false;
        }
    }
    true
}

/// Strict MQTT 3.1.1 topic filter matcher (including §4.7.1.2 parent-level trailing `/#`).
fn filter_matches(filter: &str, topic: &str, allow_bare_wildcard: bool) -> bool {
    if !is_valid_concrete_command_topic(topic)
        || !is_valid_command_topic_filter(filter, allow_bare_wildcard)
    {
        return false;
    }
    let filter_levels: Vec<&str> = filter.split('/').collect();
    let topic_levels: Vec<&str> = topic.split('/').collect();
    for (idx, &f) in filter_levels.iter().enumerate() {
        if f == "#" {
            return true;
        }
        let Some(&t) = topic_levels.get(idx) else {
            return false;
        };
        if f != "+" && f != t {
            return false;
        }
    }
    topic_levels.len() == filter_levels.len()
}

/// Returns `true` iff `topic` is permitted for outbound MQTT commands under `allowed` and `denied`.
///
/// Fails closed: returns `false` for invalid or `$`-prefixed topics, when any valid `denied`
/// filter matches (bare `"#"` / `"+"` permitted), or when `allowed` is empty or has no matching
/// valid filter (bare `"#"` / `"+"` rejected in `allowed`).
pub fn is_command_topic_allowed(topic: &str, allowed: &[String], denied: &[String]) -> bool {
    if !is_valid_concrete_command_topic(topic) {
        return false;
    }
    if denied
        .iter()
        .any(|filter| filter_matches(filter, topic, true))
    {
        return false;
    }
    if allowed.is_empty() {
        return false;
    }
    allowed
        .iter()
        .any(|filter| filter_matches(filter, topic, false))
}

/// Whether a component or schema identifier represents a critical entity class.
pub fn is_critical_component(component: &str) -> bool {
    matches!(
        component,
        "lock" | "cover" | "alarm_control_panel" | "valve" | "siren" | "security_system@1"
    )
}

/// Whether a schema name carries `SafetyClass::Critical` in `wrath-adapter-mqtt`.
pub(crate) fn is_critical_schema(schema: &SchemaName) -> bool {
    matches!(
        schema.as_str(),
        "lock@1"
            | "cover@1"
            | "valve@1"
            | "security_system@1"
            | "lock.command.request@1"
            | "cover.command.request@1"
    )
}

/// Whether a binding is critical by component class or any emitted/accepted schema.
pub fn is_critical_binding(
    config: &DiscoveryConfig,
    emitted: &[SchemaName],
    accepted: &[SchemaName],
) -> bool {
    config.component.is_critical()
        || is_critical_component(config.component.as_str())
        || emitted
            .iter()
            .chain(accepted.iter())
            .any(is_critical_schema)
}

/// Whether a grouped discovery `topic_key` (`<group>#<component>/<object_id>`) names a critical component.
pub(crate) fn is_critical_topic_key(topic_key: &str) -> bool {
    topic_key
        .rsplit_once('#')
        .and_then(|(_, rest)| rest.split('/').next())
        .is_some_and(is_critical_component)
}

/// Whether a `DiscoveryConfig::topics` key names an outbound command topic.
pub(crate) fn is_command_topic_key(key: &str) -> bool {
    key == "command_topic"
        || key.ends_with("_command_topic")
        || (key.starts_with("set_") && key.ends_with("_topic"))
}

/// Returns every concrete command topic referenced by `config`, without duplicates.
pub fn command_topics(config: &DiscoveryConfig) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut push = |topic: &str| {
        if seen.insert(topic.to_string()) {
            out.push(topic.to_string());
        }
    };
    for slot in [
        &config.command_topic,
        &config.brightness_command_topic,
        &config.rgb_command_topic,
        &config.color_temp_command_topic,
        &config.set_position_topic,
        &config.temperature_command_topic,
        &config.mode_command_topic,
        &config.percentage_command_topic,
    ] {
        if let Some(topic) = slot.as_deref() {
            push(topic);
        }
    }
    for (key, topic) in &config.topics {
        if is_command_topic_key(key) {
            push(topic);
        }
    }
    out
}

/// Retains only command topics for which `keep(field, topic)` returns `true`, clearing both
/// typed fields and matching entries in `config.topics`. Returns removed `(field, topic)` pairs.
pub(crate) fn retain_command_topics(
    config: &mut DiscoveryConfig,
    mut keep: impl FnMut(&str, &str) -> bool,
) -> Vec<(String, String)> {
    let mut removed = Vec::new();
    let mut kept_typed: Vec<(&'static str, String)> = Vec::new();
    let typed: [(&'static str, &mut Option<String>); 8] = [
        ("command_topic", &mut config.command_topic),
        (
            "brightness_command_topic",
            &mut config.brightness_command_topic,
        ),
        ("rgb_command_topic", &mut config.rgb_command_topic),
        (
            "color_temp_command_topic",
            &mut config.color_temp_command_topic,
        ),
        ("set_position_topic", &mut config.set_position_topic),
        (
            "temperature_command_topic",
            &mut config.temperature_command_topic,
        ),
        ("mode_command_topic", &mut config.mode_command_topic),
        (
            "percentage_command_topic",
            &mut config.percentage_command_topic,
        ),
    ];
    for (field, slot) in typed {
        if let Some(topic) = slot.as_deref() {
            if keep(field, topic) {
                kept_typed.push((field, topic.to_string()));
            } else if let Some(dropped) = slot.take() {
                config.topics.remove(field);
                removed.push((field.to_string(), dropped));
            }
        }
    }
    let extra_keys: Vec<String> = config
        .topics
        .keys()
        .filter(|key| is_command_topic_key(key))
        .cloned()
        .collect();
    for key in extra_keys {
        let Some(topic) = config.topics.get(&key).cloned() else {
            continue;
        };
        if kept_typed.iter().any(|(k, v)| *k == key && *v == topic) {
            continue;
        }
        if !keep(&key, &topic) {
            config.topics.remove(&key);
            removed.push((key, topic));
        }
    }
    removed
}

fn has_topic(config: &DiscoveryConfig, typed: Option<&String>, key: &str) -> bool {
    typed.is_some() || config.topic(key).is_some()
}

/// Whether `config` currently holds at least one command topic backing `schema`.
pub(crate) fn is_schema_writable(config: &DiscoveryConfig, schema: &SchemaName) -> bool {
    let cmd = has_topic(config, config.command_topic.as_ref(), "command_topic");
    let bri = has_topic(
        config,
        config.brightness_command_topic.as_ref(),
        "brightness_command_topic",
    );
    let ct = has_topic(
        config,
        config.color_temp_command_topic.as_ref(),
        "color_temp_command_topic",
    );
    let rgb = has_topic(
        config,
        config.rgb_command_topic.as_ref(),
        "rgb_command_topic",
    );
    let color = rgb
        || config.topic("hs_command_topic").is_some()
        || config.topic("xy_command_topic").is_some();
    let mode = has_topic(
        config,
        config.mode_command_topic.as_ref(),
        "mode_command_topic",
    );
    let temp = has_topic(
        config,
        config.temperature_command_topic.as_ref(),
        "temperature_command_topic",
    );
    let pct = has_topic(
        config,
        config.percentage_command_topic.as_ref(),
        "percentage_command_topic",
    );
    let pos = has_topic(
        config,
        config.set_position_topic.as_ref(),
        "set_position_topic",
    );

    match (config.component, schema.as_str()) {
        (DiscoveryComponent::Light, s) => {
            if matches!(config.light_schema.as_str(), "json" | "template") {
                matches!(
                    s,
                    "switch@1" | "brightness@1" | "color_temp@1" | "color@1"
                        | "light.command.request@1"
                ) && cmd
            } else {
                match s {
                    "switch@1" => cmd,
                    "brightness@1" => bri,
                    "color_temp@1" => ct,
                    "color@1" => color,
                    "light.command.request@1" => cmd || bri || rgb || ct,
                    _ => false,
                }
            }
        }
        (DiscoveryComponent::Switch, "switch@1" | "switch.command.request@1")
        | (DiscoveryComponent::Lock, "lock@1")
        | (DiscoveryComponent::Valve, "valve@1")
        | (DiscoveryComponent::AlarmControlPanel, "security_system@1")
        | (DiscoveryComponent::Button, "button.command.request@1")
        | (DiscoveryComponent::Number, "mqtt.number@1")
        | (DiscoveryComponent::Select, "mqtt.select@1")
        | (DiscoveryComponent::Scene, "mqtt.scene@1") => cmd,
        (DiscoveryComponent::Cover, "cover@1") => {
            cmd || pos || config.topic("tilt_command_topic").is_some()
        }
        (DiscoveryComponent::Climate, "thermostat@1" | "climate.command.request@1") => mode || temp,
        (DiscoveryComponent::Fan, "fan@1" | "fan.command.request@1") => cmd || pct,
        (DiscoveryComponent::Humidifier, "switch@1") => cmd,
        (DiscoveryComponent::Humidifier, "mqtt.humidifier@1") => {
            cmd || mode || config.topic("target_humidity_command_topic").is_some()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wrath_adapter_sdk::wrath_core::SafetyClass;

    use super::*;
    use crate::discovery::DiscoveryTopic;
    use crate::schemas;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn command_topic_policy_enforces_strict_mqtt_rules() {
        assert!(!is_command_topic_allowed("home/lamp/set", &[], &[]));
        assert!(!is_command_topic_allowed(
            "home/lamp/set",
            &list(&["#"]),
            &[]
        ));
        assert!(!is_command_topic_allowed("lamp", &list(&["+"]), &[]));
        assert!(is_command_topic_allowed(
            "home/lamp/set",
            &list(&["#", "home/#"]),
            &[]
        ));
        assert!(!is_command_topic_allowed(
            "other/lamp/set",
            &list(&["#", "home/#"]),
            &[]
        ));
        assert!(is_command_topic_allowed(
            "home",
            &list(&["home/#"]),
            &[]
        ));
        assert!(is_command_topic_allowed(
            "home/lamp/set",
            &list(&["home/+/set"]),
            &[]
        ));
        assert!(!is_command_topic_allowed(
            "home/a/b/set",
            &list(&["home/+/set"]),
            &[]
        ));
        assert!(!is_command_topic_allowed(
            "home/lamp/set",
            &list(&["home/#"]),
            &list(&["#"])
        ));
        assert!(!is_command_topic_allowed(
            "home",
            &list(&["home/#"]),
            &list(&["+"])
        ));
        assert!(is_command_topic_allowed(
            "home/lamp",
            &list(&["home/#"]),
            &list(&["+"])
        ));

        for bad_topic in [
            "",
            "   ",
            "$SYS/broker/shutdown",
            "home/+/set",
            "home/#",
            "home/a\0b",
            "home/a\rb",
            "home/a\nb",
        ] {
            assert!(
                !is_command_topic_allowed(bad_topic, &list(&["home/#", "$SYS/#"]), &[]),
                "expected bad topic rejected: {bad_topic:?}"
            );
        }

        for bad_filter in [
            "",
            "   ",
            "home/#/set",
            "home/foo#",
            "home/foo+",
            "home/+foo",
            "home/a\0b",
            "home/a\nb",
        ] {
            assert!(
                !is_valid_command_topic_filter(bad_filter, true),
                "expected bad filter rejected: {bad_filter:?}"
            );
        }
    }

    #[test]
    fn critical_schema_list_covers_every_critical_descriptor() {
        for desc in schemas::all_mqtt_schemas() {
            if desc.safety == SafetyClass::Critical {
                assert!(
                    is_critical_schema(&desc.name),
                    "missing critical schema in policy: {}",
                    desc.name
                );
            }
        }
        for name in [
            "lock",
            "cover",
            "alarm_control_panel",
            "valve",
            "siren",
            "security_system@1",
        ] {
            assert!(is_critical_component(name), "{name}");
        }
        assert!(!is_critical_component("switch"));
    }

    #[test]
    fn retain_command_topics_clears_typed_and_generic_entries_without_touching_state() {
        let topic = DiscoveryTopic::parse("homeassistant/light/l/config", "homeassistant").unwrap();
        let mut cfg = DiscoveryConfig::from_value(
            &topic,
            &json!({
                "state_topic": "home/l/state",
                "command_topic": "home/l/set",
                "brightness_command_topic": "bad/l/bri",
                "hs_command_topic": "bad/l/hs",
                "hs_state_topic": "bad/l/hs_state",
            }),
        )
        .unwrap();
        let removed = retain_command_topics(&mut cfg, |_, t| t.starts_with("home/"));
        assert_eq!(removed.len(), 2);
        assert_eq!(cfg.command_topic.as_deref(), Some("home/l/set"));
        assert_eq!(cfg.brightness_command_topic, None);
        assert_eq!(cfg.topic("brightness_command_topic"), None);
        assert_eq!(cfg.topic("hs_command_topic"), None);
        assert_eq!(cfg.topic("hs_state_topic"), Some("bad/l/hs_state"));
        assert_eq!(command_topics(&cfg), vec!["home/l/set".to_string()]);
    }
}