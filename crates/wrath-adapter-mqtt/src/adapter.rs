//! `MqttAdapter`: bridges an MQTT broker (with Home Assistant MQTT Discovery and Tasmota's
//! own discovery) onto the Wrath EventBus using only the public `wrath-core` adapter API.
//!
//! This is the I/O shell. What a payload means lives in the pure modules:
//! [`crate::discovery`] (HA discovery), [`crate::tasmota`] (Tasmota discovery) and
//! [`crate::codec`] (MQTT messages to and from Wrath's standard traits).
//!
//! # Critical entities
//!
//! A lock, cover, valve or alarm panel mounts with its `SafetyClass::Critical` trait
//! (`lock@1`, `cover@1`, `valve@1`, `security_system@1`) and accepts nothing else, so the hub's
//! Critical rules (pinning, approval) always apply to it. A write to one is never reported as
//! done until the device's own state report says so.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::watch;
use wrath_adapter_sdk::schemas as sdk;
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Event, EventKind, Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalKind, RouteFilter, SandboxCapability, SchemaName, SchemaPattern, SubscriberClass,
    ThingId,
};
use tracing::{debug, warn};

use crate::codec;
use crate::discovery::{
    parse_device_discovery, DeviceComponentEntry, DeviceDiscoveryTopic, DeviceMetadata,
    DiscoveryComponent, DiscoveryConfig, DiscoveryTopic,
};
use crate::policy;
use crate::schemas;
use crate::tasmota::{self, TasmotaDevice, TasmotaKind, TasmotaTopic};
use crate::transport::{MqttMessage, MqttTransport, MqttTransportEvent, QoS};

/// Default maximum number of concurrently mounted MQTT-discovered Things.
pub const DEFAULT_MAX_MOUNTED_THINGS: usize = 2048;

/// Default maximum number of retired path tombstones retained in memory.
pub const DEFAULT_MAX_RETIRED_PATHS: usize = 2048;

/// Default topic prefix Tasmota announces itself under (`SetOption19 0`).
pub const DEFAULT_TASMOTA_DISCOVERY_PREFIX: &str = "tasmota/discovery";

/// Configuration for [`MqttAdapter`].
#[derive(Debug, Clone)]
pub struct MqttAdapterConfig {
    pub name: String,
    pub principal: PrincipalId,
    pub owned_prefix: Path,
    pub discovery_prefix: String,
    pub egress: EgressRule,
    pub birth_topic: Option<String>,
    pub birth_payload: String,
    pub max_mounted_things: usize,
    pub max_retired_paths: usize,
    /// Also report the older MQTT-only facts (`light.state@1`, `lock.state@1`) and take the
    /// older MQTT-only requests (`light.command.request@1`) on non-Critical entities, next to
    /// the standard traits. On by default so existing routines keep working.
    pub emit_legacy_schemas: bool,
    /// Where Tasmota's own discovery is read from; `None` turns it off.
    pub tasmota_discovery_prefix: Option<String>,
    /// Skip entities Zigbee2MQTT announces, for a hub whose Zigbee integration already reads
    /// the same Zigbee2MQTT bridge, so each device is mounted once.
    pub skip_z2m_bridge_devices: bool,
    /// Skip entities whose discovery `origin` name starts with one of these (compared without
    /// regard to case), for bridges another integration already covers.
    pub ignore_origin_prefixes: Vec<String>,
    /// MQTT 3.1.1 topic filters allowed for outbound commands. Empty by default (fail closed):
    /// discovered devices stay read-only until configured. Bare `"#"` and `"+"` are rejected.
    pub allowed_command_topics: Vec<String>,
    /// MQTT 3.1.1 topic filters blocked from outbound commands even when matched by
    /// `allowed_command_topics`. Bare `"#"` and `"+"` are permitted here.
    pub denied_command_topics: Vec<String>,
}

impl Default for MqttAdapterConfig {
    fn default() -> Self {
        Self {
            name: "wrath-adapter-mqtt".to_string(),
            principal: PrincipalId::new("/adapters/mqtt").expect("static principal valid"),
            owned_prefix: Path::new("/adapters/mqtt").expect("static prefix valid"),
            discovery_prefix: "homeassistant".to_string(),
            egress: EgressRule::LocalOnly {
                cidrs: vec![
                    "127.0.0.1/32".to_string(),
                    "10.0.0.0/8".to_string(),
                    "172.16.0.0/12".to_string(),
                    "192.168.0.0/16".to_string(),
                ],
            },
            birth_topic: None,
            birth_payload: "online".to_string(),
            max_mounted_things: DEFAULT_MAX_MOUNTED_THINGS,
            max_retired_paths: DEFAULT_MAX_RETIRED_PATHS,
            emit_legacy_schemas: true,
            tasmota_discovery_prefix: Some(DEFAULT_TASMOTA_DISCOVERY_PREFIX.to_string()),
            skip_z2m_bridge_devices: false,
            ignore_origin_prefixes: Vec::new(),
            allowed_command_topics: Vec::new(),
            denied_command_topics: Vec::new(),
        }
    }
}

impl MqttAdapterConfig {
    /// Whether an entity announced by `config` belongs to a bridge this hub reads another way.
    pub fn skips(&self, config: &DiscoveryConfig) -> bool {
        if self.skip_z2m_bridge_devices && config.is_from_zigbee2mqtt() {
            return true;
        }
        let Some(origin) = config.origin.as_ref().and_then(|o| o.name.as_deref()) else {
            return false;
        };
        let origin = origin.trim().to_ascii_lowercase();
        self.ignore_origin_prefixes
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .any(|p| !p.is_empty() && origin.starts_with(&p))
    }
}

/// Public snapshot describing a mounted MQTT-discovered Thing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedThingInfo {
    pub unique_id: String,
    pub thing_id: ThingId,
    pub path: Path,
    pub component: DiscoveryComponent,
    pub name: Option<String>,
    pub device: Option<DeviceMetadata>,
    pub available: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum AvailabilityStatus {
    Up,
    Down,
}

enum GroupUpdate {
    Clear,
    Replace {
        entries: Vec<(DiscoveryTopic, DiscoveryConfig)>,
        had_invalid: bool,
    },
}

struct CriticalSnapshot {
    topic_key: String,
    unique_id: String,
    command_topics: BTreeSet<String>,
}

mod registry;
use registry::{ActiveBinding, RegistryState};

/// Clean-room MQTT & Home Assistant MQTT Discovery Adapter.
pub struct MqttAdapter {
    config: MqttAdapterConfig,
    manifest: AdapterManifest,
    transport: Arc<dyn MqttTransport>,
    registry: Arc<RwLock<RegistryState>>,
}

impl MqttAdapter {
    /// Builds a new [`MqttAdapter`] over any [`MqttTransport`] implementation.
    pub fn new(config: MqttAdapterConfig, transport: Arc<dyn MqttTransport>) -> Self {
        let prefix_glob = PathGlob::new(format!("{}/**", config.owned_prefix.as_str()))
            .expect("valid owned_prefix yields valid glob");

        let mut schemas_emitted: Vec<SchemaName> =
            schemas::all_mqtt_schemas().into_iter().map(|s| s.name).collect();
        schemas_emitted.push(SchemaName::adapter_health());

        let mut schemas_accepted = vec![
            schemas::light_command_request(),
            schemas::switch_command_request(),
            schemas::cover_command_request(),
            schemas::lock_command_request(),
            schemas::climate_command_request(),
            schemas::button_command_request(),
            schemas::fan_command_request(),
        ];
        schemas_accepted.extend([
            sdk::switch(),
            sdk::brightness(),
            sdk::color(),
            sdk::color_temp(),
            sdk::fan(),
            sdk::cover(),
            sdk::lock(),
            sdk::valve(),
            sdk::thermostat(),
            sdk::security_system(),
            schemas::number(),
            schemas::select(),
            schemas::scene(),
            schemas::humidifier(),
        ]);

        let bus_grants = vec![
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(prefix_glob.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::ExactPath(config.owned_prefix.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            )
            .with_follow_new(true),
            Grant::new(
                config.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(prefix_glob.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Mount,
                GrantTarget::PathGlob(prefix_glob),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(Path::new("/system/bus").expect("static bus path valid")),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ];

        let manifest = AdapterManifest {
            name: config.name.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            // C4: bus stamps Origin from PrincipalKind; inbound broker messages are untrusted.
            principal_kind: PrincipalKind::ExternalUntrusted,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted,
            schemas_accepted,
            bus_grants,
            sandbox: vec![SandboxCapability::Egress(config.egress.clone())],
        };

        Self {
            config,
            manifest,
            transport,
            registry: Arc::new(RwLock::new(RegistryState::default())),
        }
    }

    /// Returns a snapshot of all currently mounted MQTT Things.
    pub fn mounted_things(&self) -> Vec<MountedThingInfo> {
        self.registry.read().mounted().map(info_of).collect()
    }

    /// Looks up a currently mounted MQTT Thing by its stable `unique_id`.
    pub fn thing_by_unique_id(&self, unique_id: &str) -> Option<MountedThingInfo> {
        self.registry.read().active(unique_id).map(info_of)
    }

    async fn subscribe_discovery_topics(&self) -> Result<(), CoreError> {
        let prefix = self.config.discovery_prefix.trim_matches('/');
        // `<prefix>/+/+/config` and `<prefix>/+/+/+/config` also match device discovery
        // (`<prefix>/device/[<node_id>/]<object_id>/config`).
        let mut filters = vec![format!("{prefix}/+/+/config"), format!("{prefix}/+/+/+/config")];
        if let Some(tasmota) = self.tasmota_prefix() {
            filters.push(format!("{tasmota}/+/config"));
            filters.push(format!("{tasmota}/+/sensors"));
        }
        for filter in filters {
            self.transport
                .subscribe(&filter, QoS::AtLeastOnce)
                .await
                .map_err(|e| CoreError::Adapter(e.to_string()))?;
        }

        // Operator-configured birth/LWT announcement; exempt from `allowed_command_topics`.
        if let Some(birth_topic) = &self.config.birth_topic {
            let _ = self
                .transport
                .publish(
                    MqttMessage::new(birth_topic.clone(), self.config.birth_payload.as_bytes())
                        .with_qos(QoS::AtLeastOnce)
                        .with_retain(false),
                )
                .await;
        }
        Ok(())
    }

    fn tasmota_prefix(&self) -> Option<&str> {
        self.config
            .tasmota_discovery_prefix
            .as_deref()
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty())
    }

    /// Publishes the broker connection's health on the bridge Thing.
    fn publish_health(&self, ctx: &AdapterContext, thing: Option<ThingId>, payload: Value) {
        let Some(thing_id) = thing else {
            return;
        };
        let event = Event::fact(
            thing_id,
            self.config.owned_prefix.clone(),
            SchemaName::adapter_health(),
            payload,
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        if let Err(err) = ctx.emit(event) {
            debug!(error = %err, "could not publish the MQTT connection health");
        }
    }

    /// Resubscribes every active Thing state/availability topic after an MQTT reconnect.
    async fn resubscribe_active_topics(&self) {
        let active_topics: Vec<(String, QoS)> = {
            let reg = self.registry.read();
            reg.topics()
                .iter()
                .map(|(topic, uids)| {
                    let max_qos = uids
                        .iter()
                        .filter_map(|uid| reg.active(uid))
                        .map(|b| b.config().qos)
                        .max()
                        .unwrap_or(0);
                    (topic.clone(), QoS::from_u8(max_qos))
                })
                .collect()
        };

        for (topic, qos) in active_topics {
            if let Err(err) = self.transport.subscribe(&topic, qos).await {
                warn!(topic = %topic, error = %err, "failed to resubscribe active MQTT topic on reconnect");
            }
        }
    }

    async fn handle_mqtt_message(&self, ctx: &AdapterContext, msg: MqttMessage) {
        if let Some(device_topic) =
            DeviceDiscoveryTopic::parse(&msg.topic, &self.config.discovery_prefix)
        {
            self.handle_device_discovery(ctx, &device_topic, &msg.payload)
                .await;
            return;
        }
        if let Some(disc_topic) = DiscoveryTopic::parse(&msg.topic, &self.config.discovery_prefix) {
            if msg.payload.is_empty() {
                self.remove_topic_key(
                    ctx,
                    &disc_topic.topic_key(),
                    disc_topic.component.is_critical(),
                )
                .await;
            } else {
                match DiscoveryConfig::parse_json(&disc_topic, &msg.payload) {
                    Ok(config) => {
                        let _ = self.upsert(ctx, &disc_topic, config).await;
                    }
                    Err(err) => {
                        warn!(topic = %disc_topic.topic_key(), error = %err, "ignoring invalid MQTT discovery config");
                    }
                }
            }
            return;
        }
        if let Some(prefix) = self.tasmota_prefix() {
            if let Some(tasmota_topic) = TasmotaTopic::parse(&msg.topic, prefix) {
                self.handle_tasmota(ctx, &tasmota_topic, &msg.payload).await;
                return;
            }
        }

        self.handle_data_publish(ctx, &msg);
    }

    async fn handle_device_discovery(
        &self,
        ctx: &AdapterContext,
        topic: &DeviceDiscoveryTopic,
        payload: &[u8],
    ) {
        let group = topic.group_key();
        if payload.is_empty() {
            self.apply_group(ctx, &group, GroupUpdate::Clear).await;
            return;
        }
        let entries = match parse_device_discovery(topic, payload) {
            Ok(entries) => entries,
            Err(err) => {
                warn!(topic = %group, error = %err, "ignoring invalid MQTT device discovery config");
                return;
            }
        };
        let mut configs = Vec::new();
        let mut had_invalid = false;
        for entry in entries {
            match entry {
                DeviceComponentEntry::Config(boxed) => configs.push(*boxed),
                DeviceComponentEntry::Removed(_) => {}
                DeviceComponentEntry::Invalid { key, reason } => {
                    had_invalid = true;
                    warn!(topic = %group, component = %key, reason = %reason, "ignoring an invalid component of an MQTT device");
                }
            }
        }
        self.apply_group(
            ctx,
            &group,
            GroupUpdate::Replace {
                entries: configs,
                had_invalid,
            },
        )
        .await;
    }

    async fn handle_tasmota(&self, ctx: &AdapterContext, topic: &TasmotaTopic, payload: &[u8]) {
        let prefix = topic.prefix.clone();
        let config_group = topic.config_group();
        let sensors_group = topic.sensors_group();
        match topic.kind {
            TasmotaKind::Config => {
                if payload.is_empty() {
                    self.registry.write().forget_device(&topic.mac);
                    self.apply_group(ctx, &config_group, GroupUpdate::Clear)
                        .await;
                    self.apply_group(ctx, &sensors_group, GroupUpdate::Clear)
                        .await;
                    return;
                }
                let device = match tasmota::parse_config(topic, payload) {
                    Ok(device) => device,
                    Err(err) => {
                        warn!(mac = %topic.mac, error = %err, "ignoring an invalid Tasmota discovery config");
                        return;
                    }
                };
                let entities = match device.entities(&config_group, &prefix) {
                    Ok(entities) => entities,
                    Err(err) => {
                        warn!(mac = %topic.mac, error = %err, "ignoring an invalid Tasmota discovery config");
                        return;
                    }
                };
                let Ok(pending) = self
                    .registry
                    .write()
                    .configure(device.clone(), self.config.max_mounted_things)
                else {
                    warn!(mac = %topic.mac, "ignoring a Tasmota device: too many devices");
                    return;
                };
                let (entries, had_invalid) = parse_entities(entities);
                self.apply_group(
                    ctx,
                    &config_group,
                    GroupUpdate::Replace {
                        entries,
                        had_invalid,
                    },
                )
                .await;
                if let Some(sensors) = pending {
                    self.apply_tasmota_sensors(ctx, &device, &sensors_group, &prefix, &sensors)
                        .await;
                }
            }
            TasmotaKind::Sensors => {
                let device = self.registry.write().sensors(
                    &topic.mac,
                    payload,
                    self.config.max_mounted_things,
                );
                if payload.is_empty() {
                    self.apply_group(ctx, &sensors_group, GroupUpdate::Clear)
                        .await;
                    return;
                }
                if let Some(device) = device {
                    self.apply_tasmota_sensors(ctx, &device, &sensors_group, &prefix, payload)
                        .await;
                }
            }
        }
    }

    async fn apply_tasmota_sensors(
        &self,
        ctx: &AdapterContext,
        device: &TasmotaDevice,
        group: &str,
        prefix: &str,
        payload: &[u8],
    ) {
        match device.sensor_entities(group, prefix, payload) {
            Ok(entities) => {
                let (entries, had_invalid) = parse_entities(entities);
                self.apply_group(
                    ctx,
                    group,
                    GroupUpdate::Replace {
                        entries,
                        had_invalid,
                    },
                )
                .await;
            }
            Err(err) => {
                warn!(mac = %device.mac, error = %err, "ignoring invalid Tasmota sensors");
            }
        }
    }

    /// Mounts what a multi-entity discovery message announces now and removes what it
    /// announced before and no longer does, keeping existing critical bindings alive whenever
    /// a non-empty payload contains invalid components, a failed critical component, or a
    /// conflicting non-critical replacement.
    async fn apply_group(&self, ctx: &AdapterContext, group: &str, update: GroupUpdate) {
        let (entries, had_invalid) = match update {
            GroupUpdate::Clear => {
                let old_keys = self
                    .registry
                    .write()
                    .update_group(group, &BTreeSet::new(), self.config.max_mounted_things)
                    .unwrap_or_default();
                for key in &old_keys {
                    self.remove_topic_key(ctx, key, policy::is_critical_topic_key(key))
                        .await;
                }
                return;
            }
            GroupUpdate::Replace {
                entries,
                had_invalid,
            } => (entries, had_invalid),
        };

        let new_keys: BTreeSet<String> = entries.iter().map(|(t, _)| t.topic_key()).collect();
        let (old_keys, absent_non_critical, absent_critical) = {
            let reg = self.registry.read();
            let Some(old_keys) =
                reg.plan_group(group, !entries.is_empty(), self.config.max_mounted_things)
            else {
                warn!(%group, "ignoring an MQTT device: too many devices");
                return;
            };
            let mut non_critical = Vec::new();
            let mut critical = Vec::new();
            for key in old_keys.difference(&new_keys) {
                if let Some(binding) = reg.active_by_topic_key(key) {
                    if binding.is_critical() {
                        critical.push(CriticalSnapshot {
                            topic_key: key.clone(),
                            unique_id: binding.config().unique_id.clone(),
                            command_topics: binding.all_command_topics(),
                        });
                        continue;
                    }
                }
                non_critical.push(key.clone());
            }
            (old_keys, non_critical, critical)
        };

        for key in &absent_non_critical {
            self.remove_topic_key(ctx, key, false).await;
        }

        let mut critical_entries = Vec::new();
        let mut non_critical_entries = Vec::new();
        for entry in entries {
            if is_critical_entry(&entry.0, &entry.1) {
                critical_entries.push(entry);
            } else {
                non_critical_entries.push(entry);
            }
        }

        // Apply valid incoming critical entities before evaluating or mounting non-critical ones.
        let mut final_keys = BTreeSet::new();
        let mut had_failed_critical = false;
        let mut blocked_critical_uids = BTreeSet::new();
        let mut blocked_critical_topics = BTreeSet::new();
        for (topic, config) in critical_entries {
            let incoming_key = topic.topic_key();
            let raw_uid = config.unique_id.clone();
            let raw_topics = policy::command_topics(&config);
            if self.upsert(ctx, &topic, config).await {
                final_keys.insert(incoming_key);
            } else {
                had_failed_critical = true;
                blocked_critical_uids.insert(raw_uid);
                blocked_critical_topics.extend(raw_topics);
                if old_keys.contains(&incoming_key) {
                    final_keys.insert(incoming_key);
                }
            }
        }

        // Reject incoming non-critical replacements (checking raw command topics before policy
        // filtering) that collide with an absent critical binding or a failed incoming critical
        // component in this group, and keep absent critical bindings alive.
        let mut protected_critical = BTreeSet::new();
        let mut accepted_non_critical = Vec::with_capacity(non_critical_entries.len());
        for (topic, config) in non_critical_entries {
            let incoming_key = topic.topic_key();
            let incoming_topics = policy::command_topics(&config);
            let mut collided = false;
            for old in &absent_critical {
                let same_uid = config.unique_id == old.unique_id;
                let shared_topic = incoming_topics
                    .iter()
                    .any(|t| old.command_topics.contains(t));
                if same_uid || shared_topic {
                    warn!(
                        %group,
                        critical_topic_key = %old.topic_key,
                        critical_unique_id = %old.unique_id,
                        incoming_topic_key = %incoming_key,
                        incoming_unique_id = %config.unique_id,
                        "rejecting non-critical MQTT component that replaces or aliases an active critical device"
                    );
                    protected_critical.insert(old.topic_key.clone());
                    collided = true;
                }
            }
            if !collided
                && (blocked_critical_uids.contains(&config.unique_id)
                    || incoming_topics
                        .iter()
                        .any(|t| blocked_critical_topics.contains(t)))
            {
                warn!(
                    %group,
                    incoming_topic_key = %incoming_key,
                    incoming_unique_id = %config.unique_id,
                    "rejecting non-critical MQTT component that collides with a failed critical device"
                );
                collided = true;
            }
            if collided {
                if old_keys.contains(&incoming_key) {
                    final_keys.insert(incoming_key);
                }
            } else {
                final_keys.insert(incoming_key);
                accepted_non_critical.push((topic, config));
            }
        }

        if (had_invalid || had_failed_critical) && !absent_critical.is_empty() {
            warn!(
                %group,
                retained = absent_critical.len(),
                had_invalid,
                had_failed_critical,
                "keeping existing critical MQTT devices because the group discovery message had invalid or failed critical components"
            );
        }
        for old in absent_critical {
            if had_invalid || had_failed_critical || protected_critical.contains(&old.topic_key) {
                final_keys.insert(old.topic_key);
            } else {
                self.remove_topic_key(ctx, &old.topic_key, true).await;
            }
        }

        for (topic, config) in accepted_non_critical {
            let _ = self.upsert(ctx, &topic, config).await;
        }

        let _ = self.registry.write().update_group(
            group,
            &final_keys,
            self.config.max_mounted_things,
        );
    }

    async fn upsert(
        &self,
        ctx: &AdapterContext,
        disc_topic: &DiscoveryTopic,
        mut config: DiscoveryConfig,
    ) -> bool {
        if self.config.skips(&config) {
            debug!(
                unique_id = %config.unique_id,
                "skipping an MQTT entity another integration already covers"
            );
            return false;
        }
        let legacy = self.config.emit_legacy_schemas;
        let unique_id = config.unique_id.clone();
        let topic_key = disc_topic.topic_key();
        let desired_path = config.derive_thing_path(&self.config.owned_prefix, disc_topic);
        let raw_command_topics: BTreeSet<String> =
            policy::command_topics(&config).into_iter().collect();
        for (field, topic) in policy::retain_command_topics(&mut config, |_, topic| {
            policy::is_command_topic_allowed(
                topic,
                &self.config.allowed_command_topics,
                &self.config.denied_command_topics,
            )
        }) {
            warn!(
                unique_id = %unique_id,
                %field,
                %topic,
                "ignoring MQTT command topic not allowed by policy"
            );
        }
        // This task owns discovery. Stage new subscriptions before committing the mount;
        // a failed subscribe leaves the previous routes and identity untouched.
        let Some(plan) = self.registry.read().prepare(
            topic_key, desired_path, &config, self.config.max_mounted_things,
        ) else {
            return false;
        };
        let mut staged = 0;
        for topic in plan.needed() {
            if let Err(err) = self.transport.subscribe(topic, QoS::from_u8(config.qos)).await {
                warn!(%topic, error = %err, "failed to subscribe MQTT topic");
                break;
            }
            staged += 1;
        }
        let mounted = if staged == plan.needed().len() {
            self.registry.write().mount(
                ctx,
                &plan,
                raw_command_topics,
                legacy,
                self.config.max_retired_paths,
            )
        } else {
            Err(Vec::new())
        };
        let (thing_id, final_path, topics_to_unsub, config) = match mounted {
            Ok(mounted) => mounted,
            Err(released) => {
                for previous in plan.needed()[..staged].iter().chain(released.iter()) {
                    let _ = self.transport.unsubscribe(previous).await;
                }
                return false;
            }
        };
        for t in topics_to_unsub {
            if let Err(err) = self.transport.unsubscribe(&t).await {
                warn!(topic = %t, error = %err, "failed to unsubscribe stale MQTT topic");
            }
        }

        let (traits, _) = codec::trait_schemas(&config);
        let mounted_payload = json!({
            "unique_id": unique_id,
            "component": config.component,
            "name": config.name,
            "device_class": config.device_class,
            "unit_of_measurement": config.unit_of_measurement,
            "device": config.device,
            "origin": config.origin,
            "state_topic": config.state_topic,
            "command_topic": config.command_topic,
            "traits": traits.iter().map(SchemaName::as_str).collect::<Vec<_>>(),
            "critical": config.component.is_critical(),
        });
        let event = Event::fact(
            thing_id,
            final_path,
            schemas::mqtt_thing_mounted(),
            mounted_payload,
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        if let Err(err) = ctx.emit(event) {
            warn!(error = %err, "Could not announce a new MQTT device");
        }
        true
    }

    async fn remove_topic_key(&self, ctx: &AdapterContext, topic_key: &str, allow_critical: bool) {
        let Some((binding, topics_to_unsub)) = self
            .registry
            .write()
            .retire(ctx, topic_key, self.config.max_retired_paths, allow_critical)
        else {
            return;
        };
        for t in topics_to_unsub {
            let _ = self.transport.unsubscribe(&t).await;
        }

        let avty_event = Event::fact(
            binding.thing_id(),
            binding.path().clone(),
            schemas::availability(),
            json!({
                "status": AvailabilityStatus::Down,
                "reason": "config_removed",
                "unique_id": binding.config().unique_id,
            }),
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        let _ = ctx.emit(avty_event);

        let unmount_event = Event::fact(
            binding.thing_id(),
            binding.path().clone(),
            schemas::mqtt_thing_unmounted(),
            json!({
                "unique_id": binding.config().unique_id,
                "component": binding.config().component,
                "topic_key": binding.topic_key(),
            }),
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        let _ = ctx.emit(unmount_event);
    }

    fn handle_data_publish(&self, ctx: &AdapterContext, msg: &MqttMessage) {
        let Ok(raw_text) = msg.payload_str() else {
            return;
        };
        let events_to_emit = self.registry.write().events(
            msg, raw_text, ctx.principal(), self.config.emit_legacy_schemas,
        );

        for ev in events_to_emit {
            if let Err(err) = ctx.emit(ev) {
                // A Critical trait on a Thing nobody has confirmed yet cannot be emitted; the
                // hub says so here, and the Thing reports once a person pins it.
                debug!(error = %err, "failed to emit normalized MQTT event");
            }
        }
    }

    /// Answers `request` with `adapter.error@1` (`ok: false`).
    fn refuse(&self, ctx: &AdapterContext, request: &Event, code: &str, message: &str) {
        let resp = Event::response_to(
            request,
            sdk::adapter_error(),
            json!({ "ok": false, "code": code, "message": message }),
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        if let Err(err) = ctx.emit(resp) {
            warn!(error = %err, "Could not answer an MQTT command");
        }
    }

    fn command_publish_denied(&self, is_critical: bool, messages: &[MqttMessage]) -> Option<String> {
        for msg in messages {
            if !policy::is_command_topic_allowed(
                &msg.topic,
                &self.config.allowed_command_topics,
                &self.config.denied_command_topics,
            ) {
                warn!(
                    topic = %msg.topic,
                    "blocking MQTT command to a topic not allowed by policy"
                );
                return Some(format!("MQTT command topic '{}' is not allowed", msg.topic));
            }
            if !is_critical && self.registry.read().is_critical_command_topic(&msg.topic) {
                warn!(
                    topic = %msg.topic,
                    "blocking MQTT command to a topic owned by a critical device"
                );
                return Some(format!(
                    "MQTT command topic '{}' is owned by a critical device",
                    msg.topic
                ));
            }
        }
        None
    }

    async fn handle_bus_request(&self, ctx: &AdapterContext, request: &Event) {
        let binding_info = {
            let reg = self.registry.read();
            reg.by_thing(&request.thing_id).map(|b| {
                (
                    b.config().clone(),
                    b.accepted().to_vec(),
                    b.cached_state().clone(),
                    b.thing_id(),
                    b.path().clone(),
                    b.is_critical(),
                )
            })
        };

        let Some((config, accepted, cache, thing_id, path, is_critical)) = binding_info else {
            return;
        };

        if !accepted.contains(&request.schema) {
            let message = if config.component.is_critical() {
                format!(
                    "this {} takes only its Critical trait, not {}",
                    config.component.as_str(),
                    request.schema
                )
            } else {
                format!(
                    "this {} does not take {}",
                    config.component.as_str(),
                    request.schema
                )
            };
            self.refuse(ctx, request, "unsupported_command", &message);
            return;
        }

        if codec::is_legacy_request(&request.schema) {
            self.handle_legacy_request(ctx, request, &config, is_critical)
                .await;
            return;
        }

        let encoded =
            match codec::encode_command(&config, &cache, &request.schema, &request.payload) {
                Ok(encoded) => encoded,
                Err(err) => {
                    self.refuse(ctx, request, err.code, &err.message);
                    return;
                }
            };

        if let Some(reason) = self.command_publish_denied(is_critical, &encoded.messages) {
            self.refuse(ctx, request, "command_topic_denied", &reason);
            return;
        }

        let mut published_topics = Vec::with_capacity(encoded.messages.len());
        for msg in encoded.messages {
            let topic_name = msg.topic.clone();
            if let Err(err) = self.transport.publish(msg).await {
                self.refuse(ctx, request, "disconnected", &err.to_string());
                return;
            }
            published_topics.push(topic_name);
        }

        // A Critical write is never reported as done until the device says so.
        if !config.component.is_critical() {
            for projection in encoded.optimistic {
                let fact = Event::fact(
                    thing_id,
                    path.clone(),
                    projection.schema,
                    projection.payload,
                    ctx.principal().clone(),
                    Origin::ExternalUntrusted,
                );
                if let Err(err) = ctx.emit(fact) {
                    debug!(error = %err, "could not report an optimistic MQTT state");
                }
            }
        }

        let resp = Event::response_to(
            request,
            request.schema.clone(),
            json!({ "ok": true, "published_topics": published_topics }),
            ctx.principal().clone(),
            Origin::ExternalUntrusted,
        );
        if let Err(err) = ctx.emit(resp) {
            warn!(error = %err, "Could not answer an MQTT command");
        }
    }

    /// The older MQTT-only requests, kept for non-Critical entities.
    async fn handle_legacy_request(
        &self,
        ctx: &AdapterContext,
        request: &Event,
        config: &DiscoveryConfig,
        is_critical: bool,
    ) {
        let Some(resp_schema) = schemas::response_schema_for_component(config.component) else {
            self.refuse(ctx, request, "unsupported_command", "no MQTT-only request here");
            return;
        };
        let respond = |payload: Value| {
            let resp = Event::response_to(
                request,
                resp_schema.clone(),
                payload,
                ctx.principal().clone(),
                Origin::ExternalUntrusted,
            );
            if let Err(err) = ctx.emit(resp) {
                warn!(error = %err, "Could not answer an MQTT command");
            }
        };
        let publishes = match codec::encode_legacy_command(config, &request.payload) {
            Ok(p) => p,
            Err(reason) => {
                respond(json!({ "ok": false, "error": reason, "published_topics": [] }));
                return;
            }
        };
        if let Some(reason) = self.command_publish_denied(is_critical, &publishes) {
            respond(json!({ "ok": false, "error": reason, "published_topics": [] }));
            return;
        }
        let mut published_topics = Vec::with_capacity(publishes.len());
        for msg in publishes {
            let topic_name = msg.topic.clone();
            if let Err(err) = self.transport.publish(msg).await {
                respond(json!({
                    "ok": false,
                    "error": err.to_string(),
                    "published_topics": published_topics,
                }));
                return;
            }
            published_topics.push(topic_name);
        }
        respond(json!({ "ok": true, "published_topics": published_topics }));
    }
}

fn info_of(b: &ActiveBinding) -> MountedThingInfo {
    MountedThingInfo {
        unique_id: b.config().unique_id.clone(),
        thing_id: b.thing_id(),
        path: b.path().clone(),
        component: b.config().component,
        name: b.config().name.clone(),
        device: b.config().device.clone(),
        available: b.available(),
    }
}

fn is_critical_entry(topic: &DiscoveryTopic, config: &DiscoveryConfig) -> bool {
    policy::is_critical_topic_key(&topic.topic_key())
        || config.component.is_critical()
        || policy::is_critical_component(config.component.as_str())
}

/// Parses Tasmota entities into discovery configs, tracking whether any entry failed to parse.
fn parse_entities(
    entities: Vec<(DiscoveryTopic, Value)>,
) -> (Vec<(DiscoveryTopic, DiscoveryConfig)>, bool) {
    let mut configs = Vec::new();
    let mut had_invalid = false;
    for (topic, payload) in entities {
        match DiscoveryConfig::from_value(&topic, &payload) {
            Ok(config) => configs.push((topic, config)),
            Err(err) => {
                had_invalid = true;
                warn!(topic = %topic.topic_key(), error = %err, "ignoring an invalid Tasmota entity");
            }
        }
    }
    (configs, had_invalid)
}
#[async_trait]
impl Adapter for MqttAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        for schema in schemas::all_mqtt_schemas() {
            let name = schema.name.clone();
            if let Err(err) = ctx.register_schema(schema) {
                // A shared standard trait may already be held by the hub, as another
                // integration (or the hub itself) registered it; this adapter uses that one.
                if schemas::is_shared(&name) {
                    warn!(schema = %name, error = %err, "using the hub's own definition of a shared trait");
                } else {
                    return Err(err);
                }
            }
        }

        // Register the root MQTT bridge Thing at owned_prefix if not already mounted. It
        // carries the broker connection's health (`adapter.health@1`), because the task keeps
        // running (and reconnecting) while the broker is unreachable.
        let health_thing = bridge_thing(&ctx, &self.config.owned_prefix);
        let mut link = LinkHealth::default();

        let prefix_glob = PathGlob::new(format!("{}/**", self.config.owned_prefix.as_str()))?;
        let bus_sub = ctx.subscribe(
            RouteFilter::new(GrantTarget::PathGlob(prefix_glob), SchemaPattern::Any)
                .with_retained(false),
            DeliveryClass::Reliable { capacity: 256 },
        );

        if let Err(err) = self.subscribe_discovery_topics().await {
            // The transport reports why (an unreachable broker, a TLS setup that cannot be
            // built) as a disconnect; discovery is subscribed again once it connects.
            warn!(error = %err, "could not subscribe to MQTT discovery yet");
        }

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_mqtt = self.transport.next_event() => {
                    let Some(ev) = maybe_mqtt else {
                        break;
                    };
                    match ev {
                        MqttTransportEvent::Connected => {
                            let _ = self.subscribe_discovery_topics().await;
                            self.resubscribe_active_topics().await;
                            if let Some(payload) = link.connected(&self.config.name) {
                                self.publish_health(&ctx, health_thing, payload);
                            }
                        }
                        MqttTransportEvent::Disconnected { reason } => {
                            if let Some(payload) = link.disconnected(&self.config.name, &reason) {
                                debug!(reason = %reason, "MQTT broker connection lost");
                                self.publish_health(&ctx, health_thing, payload);
                            }
                        }
                        MqttTransportEvent::Message(msg) => {
                            self.handle_mqtt_message(&ctx, msg).await;
                        }
                    }
                }
                maybe_delivery = bus_sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    if matches!(delivery.event.kind, EventKind::Request { .. }) {
                        self.handle_bus_request(&ctx, &delivery.event).await;
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }

        Ok(())
    }
}

/// The broker connection as last reported: what the hub shows for this integration.
///
/// Reports only changes, so a broker that stays unreachable (the transport retries every
/// half second) is reported once.
#[derive(Debug, Default)]
struct LinkHealth {
    last: Option<Value>,
}

impl LinkHealth {
    fn connected(&mut self, adapter: &str) -> Option<Value> {
        self.record(json!({"adapter": adapter, "status": "running"}))
    }

    fn disconnected(&mut self, adapter: &str, reason: &str) -> Option<Value> {
        let reason: String = reason.chars().filter(|c| !c.is_control()).take(300).collect();
        self.record(json!({"adapter": adapter, "status": "disconnected", "reason": reason}))
    }

    fn record(&mut self, payload: Value) -> Option<Value> {
        if self.last.as_ref() == Some(&payload) {
            return None;
        }
        self.last = Some(payload.clone());
        Some(payload)
    }
}

/// The bridge Thing at `owned_prefix`: mounted now, or found again after a restart.
fn bridge_thing(ctx: &AdapterContext, owned_prefix: &Path) -> Option<ThingId> {
    match ctx.register_thing(owned_prefix.clone(), vec![SchemaName::adapter_health()], Vec::new()) {
        Ok(thing_id) => Some(thing_id),
        Err(CoreError::PathAlreadyMounted(_)) => {
            let token = ctx
                .mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 30)
                .ok()?;
            ctx.open_session(&token).ok()?.resolve_path(owned_prefix)
        }
        Err(err) => {
            debug!(error = %err, "could not mount the MQTT bridge Thing");
            None
        }
    }
}
