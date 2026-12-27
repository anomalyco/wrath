//! Atomic ownership of discovery slots, subscription references and path tombstones.
use super::*;

#[derive(Default)]
enum AvailabilityState {
    #[default]
    Unknown,
    Known {
        per_topic: BTreeMap<String, bool>,
        aggregate: bool,
    },
}

impl ActiveBinding {
    pub(super) fn is_critical(&self) -> bool {
        policy::is_critical_binding(&self.config, &self.emitted, &self.accepted)
    }

    pub(super) fn all_command_topics(&self) -> BTreeSet<String> {
        let mut topics = self.raw_command_topics.clone();
        topics.extend(policy::command_topics(&self.config));
        topics
    }

    pub(super) fn available(&self) -> Option<bool> {
        match self.availability {
            AvailabilityState::Unknown => None,
            AvailabilityState::Known { aggregate, .. } => Some(aggregate),
        }
    }

    fn observe(&mut self, topic: &str, raw: &str) -> Option<bool> {
        let mut first = BTreeMap::new();
        let per_topic = match &mut self.availability {
            AvailabilityState::Unknown => &mut first,
            AvailabilityState::Known { per_topic, .. } => per_topic,
        };
        let aggregate = codec::apply_availability(&self.config, per_topic, topic, raw)?;
        self.availability = AvailabilityState::Known {
            per_topic: std::mem::take(per_topic),
            aggregate,
        };
        Some(aggregate)
    }
}

pub(super) struct ActiveBinding {
    pub(super) topic_key: String,
    pub(super) thing_id: ThingId,
    pub(super) path: Path,
    pub(super) config: DiscoveryConfig,
    /// Command topics declared before policy filtering so grouped downgrade checks still detect
    /// overlap when outbound command topics are stripped by policy.
    pub(super) raw_command_topics: BTreeSet<String>,
    pub(super) emitted: Vec<SchemaName>,
    /// The schemas this Thing takes requests on.
    pub(super) accepted: Vec<SchemaName>,
    /// Last known component state fields for multi-topic components (light, cover, climate, fan).
    pub(super) cached_state: Map<String, Value>,
    availability: AvailabilityState,
}

struct RetiredMount {
    emitted: Vec<SchemaName>,
    accepted: Vec<SchemaName>,
    unique_id: String,
    topic_key: String,
    thing_id: ThingId,
    was_critical: bool,
}

impl RetiredMount {
    fn is_critical(&self) -> bool {
        self.was_critical
            || self
                .emitted
                .iter()
                .chain(self.accepted.iter())
                .any(policy::is_critical_schema)
    }
}

enum MountState {
    Active(Box<ActiveBinding>),
    Retired(RetiredMount),
}

enum TasmotaLifecycle {
    PendingSensors(Vec<u8>),
    Configured {
        device: Box<TasmotaDevice>,
        sensors: Option<Vec<u8>>,
    },
}

/// Discovery is single-owner. Only a plan for an unclaimed or matching slot
/// may stage subscriptions and then install a mount.
pub(super) struct MountPlan<'a> {
    topic_key: String,
    desired_path: Path,
    config: &'a DiscoveryConfig,
    needed: Vec<String>,
}

impl MountPlan<'_> {
    pub(super) fn needed(&self) -> &[String] {
        &self.needed
    }
}

#[derive(Default)]
pub(super) struct RegistryState {
    mounts: HashMap<Path, MountState>,
    by_unique_id: HashMap<String, Path>,
    /// Discovery topic slot -> `unique_id` (needed for empty-payload unmount!).
    topic_key_to_unique_id: HashMap<String, String>,
    /// `ThingId` -> `unique_id` (for routing inbound Wrath requests).
    thing_id_to_unique_id: HashMap<ThingId, String>,
    /// MQTT state/availability topic -> list of subscribed `unique_id`s.
    mqtt_topic_refs: HashMap<String, Vec<String>>,
    retired_order: VecDeque<Path>,
    /// Multi-entity discovery messages (device discovery, Tasmota) -> the topic keys they
    /// announced last, so an entity they stop announcing is removed.
    groups: HashMap<String, BTreeSet<String>>,
    tasmota: HashMap<String, TasmotaLifecycle>,
}

impl RegistryState {
    pub(super) fn active(&self, uid: &str) -> Option<&ActiveBinding> {
        match self.mounts.get(self.by_unique_id.get(uid)?)? {
            MountState::Active(binding) => Some(binding),
            MountState::Retired(_) => None,
        }
    }

    pub(super) fn active_by_topic_key(&self, key: &str) -> Option<&ActiveBinding> {
        self.active(self.topic_key_to_unique_id.get(key)?)
    }

    /// Snapshot of `group`'s current keys, or `None` when tracking a new non-empty group would
    /// exceed `limit`.
    pub(super) fn plan_group(
        &self,
        group: &str,
        has_entries: bool,
        limit: usize,
    ) -> Option<BTreeSet<String>> {
        if let Some(existing) = self.groups.get(group) {
            return Some(existing.clone());
        }
        if has_entries && self.groups.len() >= limit {
            return None;
        }
        Some(BTreeSet::new())
    }

    fn active_mut(&mut self, uid: &str) -> Option<&mut ActiveBinding> {
        match self.mounts.get_mut(self.by_unique_id.get(uid)?)? {
            MountState::Active(binding) => Some(binding),
            MountState::Retired(_) => None,
        }
    }

    pub(super) fn update_group(
        &mut self,
        group: &str,
        keys: &BTreeSet<String>,
        limit: usize,
    ) -> Option<BTreeSet<String>> {
        if keys.is_empty() {
            return Some(self.groups.remove(group).unwrap_or_default());
        }
        if !self.groups.contains_key(group) && self.groups.len() >= limit {
            return None;
        }
        Some(
            self.groups
                .insert(group.to_string(), keys.clone())
                .unwrap_or_default(),
        )
    }

    pub(super) fn events(
        &mut self,
        msg: &MqttMessage,
        raw_text: &str,
        principal: &PrincipalId,
        legacy: bool,
    ) -> Vec<Event> {
        let Some(uids) = self.topics().get(&msg.topic).cloned() else {
            return Vec::new();
        };

        let mut out = Vec::new();
        for uid in uids {
            let Some(binding) = self.active_mut(&uid) else {
                continue;
            };

            // 1. Availability topics.
            if let Some(online) = binding.observe(&msg.topic, raw_text) {
                out.push(Event::fact(
                    binding.thing_id,
                    binding.path.clone(),
                    schemas::availability(),
                    json!({
                        "status": if online { AvailabilityStatus::Up } else { AvailabilityStatus::Down },
                        "unique_id": binding.config.unique_id,
                        "topic": msg.topic,
                    }),
                    principal.clone(),
                    Origin::ExternalUntrusted,
                ));
            }

            // 2. Component state topics, as legacy facts and standard traits.
            for projection in codec::decode_state(
                &binding.config,
                &mut binding.cached_state,
                &msg.topic,
                raw_text,
                msg.retain,
                legacy,
            ) {
                out.push(Event::fact(
                    binding.thing_id,
                    binding.path.clone(),
                    projection.schema,
                    projection.payload,
                    principal.clone(),
                    Origin::ExternalUntrusted,
                ));
            }
        }
        out
    }

    pub(super) fn mounted(&self) -> impl Iterator<Item = &ActiveBinding> {
        self.by_unique_id.keys().filter_map(|uid| self.active(uid))
    }

    pub(super) fn critical_command_topics(&self) -> BTreeSet<String> {
        let mut topics = BTreeSet::new();
        for binding in self.mounted() {
            if binding.is_critical() {
                topics.extend(policy::command_topics(&binding.config));
            }
        }
        topics
    }

    pub(super) fn is_critical_command_topic(&self, topic: &str) -> bool {
        self.mounted().any(|binding| {
            binding.is_critical()
                && policy::command_topics(&binding.config)
                    .iter()
                    .any(|owned| owned == topic)
        })
    }

    pub(super) fn by_thing(&self, id: &ThingId) -> Option<&ActiveBinding> {
        self.active(self.thing_id_to_unique_id.get(id)?)
    }

    pub(super) fn topics(&self) -> &HashMap<String, Vec<String>> {
        &self.mqtt_topic_refs
    }

    pub(super) fn forget_device(&mut self, mac: &str) {
        self.tasmota.remove(mac);
    }

    pub(super) fn configure(
        &mut self,
        device: TasmotaDevice,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, ()> {
        let mac = device.mac.clone();
        if !matches!(
            self.tasmota.get(&mac),
            Some(TasmotaLifecycle::Configured { .. })
        ) && self
            .tasmota
            .values()
            .filter(|s| matches!(s, TasmotaLifecycle::Configured { .. }))
            .count()
            >= limit
        {
            return Err(());
        }
        let sensors = match self.tasmota.remove(&mac) {
            Some(TasmotaLifecycle::PendingSensors(payload)) => Some(payload),
            Some(TasmotaLifecycle::Configured { sensors, .. }) => sensors,
            None => None,
        };
        self.tasmota.insert(
            mac,
            TasmotaLifecycle::Configured {
                device: Box::new(device),
                sensors: sensors.clone(),
            },
        );
        Ok(sensors)
    }

    pub(super) fn sensors(
        &mut self,
        mac: &str,
        payload: &[u8],
        limit: usize,
    ) -> Option<TasmotaDevice> {
        if let Some(TasmotaLifecycle::Configured { device, sensors }) = self.tasmota.get_mut(mac) {
            *sensors = (!payload.is_empty()).then(|| payload.to_vec());
            return Some(device.as_ref().clone());
        }
        if payload.is_empty() {
            self.tasmota.remove(mac);
        } else if self.tasmota.contains_key(mac)
            || self
                .tasmota
                .values()
                .filter(|s| matches!(s, TasmotaLifecycle::PendingSensors(_)))
                .count()
                < limit
        {
            self.tasmota.insert(
                mac.to_owned(),
                TasmotaLifecycle::PendingSensors(payload.to_vec()),
            );
        }
        None
    }

    pub(super) fn prepare<'a>(
        &self,
        topic_key: String,
        desired_path: Path,
        config: &'a DiscoveryConfig,
        limit: usize,
    ) -> Option<MountPlan<'a>> {
        let unique_id = &config.unique_id;
        if let Some(uid) = self.topic_key_to_unique_id.get(&topic_key) {
            if uid != unique_id {
                warn!(%topic_key, "remove the old MQTT discovery slot before changing its identity");
                return None;
            }
            if let Some(existing) = self.active(uid) {
                if existing.is_critical() && !config.component.is_critical() {
                    warn!(
                        %topic_key,
                        unique_id = %unique_id,
                        "ignoring MQTT discovery update that downgrades a critical device"
                    );
                    return None;
                }
            }
        }
        // Prevent `unique_id` takeover from a different discovery topic slot.
        if let Some(existing) = self.active(unique_id) {
            if existing.topic_key != topic_key {
                warn!(
                    unique_id = %unique_id,
                    owner_topic = %existing.topic_key,
                    attacker_topic = %topic_key,
                    "rejecting MQTT discovery unique_id takeover from a different topic_key"
                );
                return None;
            }
            if existing.is_critical() && !config.component.is_critical() {
                warn!(
                    %topic_key,
                    unique_id = %unique_id,
                    "ignoring MQTT discovery update that downgrades a critical device"
                );
                return None;
            }
        } else if self.by_unique_id.len() >= limit {
            warn!(
                unique_id = %unique_id,
                limit,
                "rejecting MQTT discovery config: max_mounted_things cap reached"
            );
            return None;
        }

        if let Some(MountState::Retired(retired)) = self.mounts.get(&desired_path) {
            if &retired.unique_id == unique_id {
                if retired.topic_key != topic_key {
                    warn!(%unique_id, %topic_key, "rejecting retired MQTT unique_id takeover");
                    return None;
                }
                if retired.is_critical() && !config.component.is_critical() {
                    warn!(
                        %unique_id,
                        %topic_key,
                        "ignoring MQTT discovery update that downgrades a critical device"
                    );
                    return None;
                }
            }
        }
        let needed = config
            .subscribed_topics()
            .into_iter()
            .filter(|topic| !self.mqtt_topic_refs.contains_key(topic))
            .collect();
        Some(MountPlan {
            topic_key,
            desired_path,
            config,
            needed,
        })
    }

    pub(super) fn mount(
        &mut self,
        ctx: &AdapterContext,
        plan: &MountPlan<'_>,
        raw_command_topics: BTreeSet<String>,
        legacy: bool,
    ) -> Option<(ThingId, Path, Vec<String>, DiscoveryConfig)> {
        let desired_path = &plan.desired_path;
        let mut config = plan.config.clone();
        let unique_id = &plan.config.unique_id;
        if !config.component.is_critical() {
            let critical_topics = self.critical_command_topics();
            if !critical_topics.is_empty() {
                for (field, topic) in
                    policy::retain_command_topics(&mut config, |_, t| !critical_topics.contains(t))
                {
                    warn!(
                        unique_id = %unique_id,
                        %field,
                        %topic,
                        "ignoring MQTT command topic owned by a critical device"
                    );
                }
            }
        }
        let (emitted, accepted) = schemas::schemas_for_config(&config, legacy);
        let binding_is_critical = policy::is_critical_binding(&config, &emitted, &accepted);

        // Re-register changed schemas under the remembered identity, dropping stale facts.
        let refresh =
            |path: &Path, id: ThingId, old_emitted: &[SchemaName], old_accepted: &[SchemaName]| {
                if emitted == old_emitted && accepted == old_accepted {
                    return Ok(id);
                }
                ctx.unmount_owned(path)?;
                ctx.register_thing(path.clone(), emitted.clone(), accepted.clone())
            };
        // Determine ThingId & Path without holding lock across awaits.
        let (thing_id, final_path) = if let Some(existing) = self.active(unique_id) {
            (
                match refresh(
                    &existing.path,
                    existing.thing_id,
                    &existing.emitted,
                    &existing.accepted,
                ) {
                    Ok(id) => id,
                    Err(err) => {
                        warn!(%err, "Could not update readings and controls for this MQTT device");
                        return None;
                    }
                },
                existing.path.clone(),
            )
        } else if let Some(MountState::Retired(retired)) = self.mounts.get(desired_path) {
            if &retired.unique_id == unique_id {
                // Same device on its original topic slot re-appeared: preserve stable ThingId.
                match refresh(
                    desired_path,
                    retired.thing_id,
                    &retired.emitted,
                    &retired.accepted,
                ) {
                    Ok(id) => (id, desired_path.clone()),
                    Err(err) => {
                        warn!(%err, "Could not update readings and controls for the returning MQTT device");
                        return None;
                    }
                }
            } else {
                // Different unique_id claiming a previously occupied path:
                // mint a brand-new ThingId via replace_hardware (Invariant 1).
                match ctx.replace_hardware(desired_path).and_then(|rep| {
                    refresh(
                        desired_path,
                        rep.new_id,
                        &retired.emitted,
                        &retired.accepted,
                    )
                }) {
                    Ok(id) => (id, desired_path.clone()),
                    Err(err) => {
                        warn!(path = %desired_path, error = %err, "failed to replace retired MQTT path");
                        return None;
                    }
                }
            }
        } else {
            match ctx.register_thing(desired_path.clone(), emitted.clone(), accepted.clone()) {
                Ok(tid) => (tid, desired_path.clone()),
                Err(CoreError::PathAlreadyMounted(_)) => {
                    // Disambiguate colliding object_id using unique_id suffix, preserving schemas!
                    let fallback = Path::new(format!(
                        "{}-{}",
                        desired_path.as_str(),
                        crate::discovery::sanitize_segment(unique_id)
                    ))
                    .expect("sanitized disambiguated path valid");
                    match ctx.register_thing(fallback.clone(), emitted.clone(), accepted.clone()) {
                        Ok(tid) => (tid, fallback),
                        Err(err) => {
                            warn!(error = %err, "Could not add an MQTT device to the hub");
                            return None;
                        }
                    }
                }
                Err(err) => {
                    warn!(path = %desired_path, error = %err, "Could not add an MQTT device to the hub");
                    return None;
                }
            }
        };

        let unused = self.install(ActiveBinding {
            topic_key: plan.topic_key.clone(),
            thing_id,
            path: final_path.clone(),
            config: config.clone(),
            raw_command_topics,
            emitted,
            accepted,
            availability: AvailabilityState::Unknown,
            cached_state: Map::new(),
        });
        if binding_is_critical {
            self.strip_critical_topics_from_non_critical(ctx, &config, legacy);
        }
        Some((thing_id, final_path, unused, config))
    }

    fn strip_critical_topics_from_non_critical(
        &mut self,
        ctx: &AdapterContext,
        critical_config: &DiscoveryConfig,
        legacy: bool,
    ) {
        let owned: BTreeSet<String> = policy::command_topics(critical_config).into_iter().collect();
        if owned.is_empty() {
            return;
        }
        let critical_uid = &critical_config.unique_id;
        let paths: Vec<Path> = self.by_unique_id.values().cloned().collect();
        let mut id_updates = Vec::new();
        for path in paths {
            let Some(MountState::Active(binding)) = self.mounts.get_mut(&path) else {
                continue;
            };
            if binding.config.unique_id == *critical_uid || binding.is_critical() {
                continue;
            }
            let removed =
                policy::retain_command_topics(&mut binding.config, |_, t| !owned.contains(t));
            if removed.is_empty() {
                continue;
            }
            let uid = binding.config.unique_id.clone();
            for (field, topic) in &removed {
                warn!(
                    unique_id = %uid,
                    critical_unique_id = %critical_uid,
                    %field,
                    %topic,
                    "removing MQTT command topic now owned by a critical device"
                );
            }
            let (new_emitted, new_accepted) = schemas::schemas_for_config(&binding.config, legacy);
            if new_emitted == binding.emitted && new_accepted == binding.accepted {
                continue;
            }
            let old_id = binding.thing_id;
            match ctx.unmount_owned(&path).and_then(|_| {
                ctx.register_thing(path.clone(), new_emitted.clone(), new_accepted.clone())
            }) {
                Ok(new_id) => {
                    binding.thing_id = new_id;
                    binding.emitted = new_emitted;
                    binding.accepted = new_accepted;
                    if new_id != old_id {
                        id_updates.push((old_id, new_id, uid));
                    }
                }
                Err(err) => {
                    binding.emitted = new_emitted;
                    binding.accepted = new_accepted;
                    warn!(
                        unique_id = %uid,
                        error = %err,
                        "could not refresh controls after removing a conflicting MQTT command topic"
                    );
                }
            }
        }
        for (old_id, new_id, uid) in id_updates {
            self.thing_id_to_unique_id.remove(&old_id);
            self.thing_id_to_unique_id.insert(new_id, uid);
        }
    }

    fn install(&mut self, mut binding: ActiveBinding) -> Vec<String> {
        let uid = &binding.config.unique_id;
        let topics = binding.config.subscribed_topics();
        let mut unused = Vec::new();
        if let Some(MountState::Active(old)) = self.mounts.remove(&binding.path) {
            self.thing_id_to_unique_id.remove(&old.thing_id);
            unused = self.release(&old, &topics);
            if old.emitted == binding.emitted && old.accepted == binding.accepted {
                if old.config.availability == binding.config.availability
                    && old.config.availability_mode == binding.config.availability_mode
                {
                    binding.availability = old.availability;
                }
                binding.cached_state = old.cached_state;
            }
        }
        self.retired_order.retain(|path| path != &binding.path);
        for topic in topics {
            let refs = self.mqtt_topic_refs.entry(topic).or_default();
            if !refs.contains(uid) {
                refs.push(uid.clone());
            }
        }
        self.topic_key_to_unique_id
            .insert(binding.topic_key.clone(), uid.clone());
        self.thing_id_to_unique_id
            .insert(binding.thing_id, uid.clone());
        self.by_unique_id.insert(uid.clone(), binding.path.clone());
        self.mounts
            .insert(binding.path.clone(), MountState::Active(Box::new(binding)));
        unused
    }

    fn release(&mut self, binding: &ActiveBinding, keep: &[String]) -> Vec<String> {
        let mut unused = Vec::new();
        for topic in binding.config.subscribed_topics() {
            if keep.contains(&topic) {
                continue;
            }
            if let Some(refs) = self.mqtt_topic_refs.get_mut(&topic) {
                refs.retain(|uid| uid != &binding.config.unique_id);
                if refs.is_empty() {
                    self.mqtt_topic_refs.remove(&topic);
                    unused.push(topic);
                }
            }
        }
        unused
    }

    pub(super) fn retire(
        &mut self,
        key: &str,
        limit: usize,
        allow_critical: bool,
    ) -> Option<(ActiveBinding, Vec<String>)> {
        if !allow_critical {
            if let Some(existing) = self.active_by_topic_key(key) {
                if existing.is_critical() {
                    warn!(
                        topic_key = %key,
                        component = existing.config.component.as_str(),
                        "ignoring removal of a critical MQTT device from a non-critical discovery topic"
                    );
                    return None;
                }
            }
        }
        let unique_id = self.topic_key_to_unique_id.remove(key)?;
        let path = self.by_unique_id.remove(&unique_id)?;
        let MountState::Active(binding) = self.mounts.remove(&path)? else {
            return None;
        };
        let was_critical = binding.is_critical();
        self.thing_id_to_unique_id.remove(&binding.thing_id);
        let unused = self.release(&binding, &[]);
        self.retired_order.push_back(path.clone());
        self.mounts.insert(
            path,
            MountState::Retired(RetiredMount {
                unique_id,
                topic_key: binding.topic_key.clone(),
                thing_id: binding.thing_id,
                emitted: binding.emitted.clone(),
                accepted: binding.accepted.clone(),
                was_critical,
            }),
        );
        while self.retired_order.len() > limit.max(1) {
            if let Some(oldest) = self.retired_order.pop_front() {
                self.mounts.remove(&oldest);
            }
        }
        Some((*binding, unused))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rediscovery_cannot_reuse_an_incomplete_all_or_stale_routes() {
        let mut reg = RegistryState::default();
        let topic =
            DiscoveryTopic::parse("homeassistant/switch/unit/config", "homeassistant").unwrap();
        let binding = |topics: &[&str]| {
            let availability: Vec<_> = topics.iter().map(|t| json!({"topic":t})).collect();
            let config = DiscoveryConfig::from_value(
                &topic,
                &json!({
                    "unique_id": "unit",
                    "state_topic": "state",
                    "availability_mode": "all",
                    "availability": availability,
                }),
            )
            .unwrap();
            ActiveBinding {
                config,
                raw_command_topics: BTreeSet::new(),
                path: Path::new("/test/unit").unwrap(),
                topic_key: topic.topic_key(),
                thing_id: ThingId::mint(),
                emitted: vec![],
                accepted: vec![],
                cached_state: Map::new(),
                availability: AvailabilityState::Unknown,
            }
        };
        let old = binding(&["a"]);
        let id = old.thing_id;
        reg.install(old);
        assert_eq!(
            reg.active_mut("unit").unwrap().observe("a", "online"),
            Some(true)
        );
        let next = binding(&["a", "b"]);
        // Dropping the plan on subscribe failure leaves all previous routes intact.
        {
            let plan = reg
                .prepare(next.topic_key.clone(), next.path.clone(), &next.config, 1)
                .unwrap();
            assert_eq!(plan.needed(), &["b"]);
        }
        assert!(!reg.topics().contains_key("b"));
        assert_eq!(reg.by_thing(&id).unwrap().available(), Some(true));
        reg.install(next);
        assert!(reg.by_thing(&id).is_none());
        let current = reg.active_mut("unit").unwrap();
        assert_eq!(current.available(), None);
        assert_eq!(current.observe("a", "online"), Some(false));
        assert_eq!(current.observe("b", "online"), Some(true));
        let (removed, _) = reg.retire(&topic.topic_key(), 1, false).unwrap();
        assert!(reg.by_thing(&removed.thing_id).is_none());
        assert!(reg.topics().is_empty());
        assert_eq!(reg.mounted().count(), 0);
    }

    #[test]
    fn configuration_consumes_pending_sensors_and_removal_forgets_them() {
        let mut reg = RegistryState::default();
        let topic =
            TasmotaTopic::parse("tasmota/discovery/001122334455/config", "tasmota/discovery")
                .unwrap();
        let device = tasmota::parse_config(
            &topic,
            br#"{
            "mac":"001122334455", "t":"unit", "ft":"%prefix%/%topic%/",
            "tp":["cmnd","stat","tele"]
        }"#,
        )
        .unwrap();
        assert!(reg.sensors(&topic.mac, b"{}", 1).is_none());
        assert_eq!(
            reg.configure(device.clone(), 1).unwrap(),
            Some(b"{}".to_vec())
        );
        assert!(matches!(
            reg.tasmota[&topic.mac],
            TasmotaLifecycle::Configured { .. }
        ));
        reg.forget_device(&topic.mac);
        assert_eq!(reg.configure(device, 1).unwrap(), None);
    }

    #[test]
    fn empty_sensors_cancel_pending_discovery() {
        let mut reg = RegistryState::default();
        reg.sensors("unit", b"{}", 1);
        reg.sensors("unit", b"", 1);
        assert!(reg.tasmota.is_empty());
    }
    #[test]
    fn critical_binding_cannot_be_downgraded_or_retired_as_non_critical() {
        let mut reg = RegistryState::default();
        let lock_topic =
            DiscoveryTopic::parse("homeassistant/lock/front/config", "homeassistant").unwrap();
        let lock_cfg = DiscoveryConfig::from_value(
            &lock_topic,
            &json!({
                "unique_id": "front_lock",
                "state_topic": "door/state",
                "command_topic": "door/set",
            }),
        )
        .unwrap();
        let path = Path::new("/test/front_lock").unwrap();
        let (emitted, accepted) = schemas::schemas_for_config(&lock_cfg, true);
        reg.install(ActiveBinding {
            topic_key: lock_topic.topic_key(),
            thing_id: ThingId::mint(),
            path: path.clone(),
            config: lock_cfg,
            raw_command_topics: BTreeSet::new(),
            emitted,
            accepted,
            cached_state: Map::new(),
            availability: AvailabilityState::Unknown,
        });

        let switch_topic =
            DiscoveryTopic::parse("homeassistant/switch/front/config", "homeassistant").unwrap();
        let switch_cfg = DiscoveryConfig::from_value(
            &switch_topic,
            &json!({
                "unique_id": "front_lock",
                "state_topic": "door/state",
                "command_topic": "door/set",
            }),
        )
        .unwrap();

        // Same topic_key downgrade from Lock to Switch is rejected.
        assert!(reg
            .prepare(lock_topic.topic_key(), path.clone(), &switch_cfg, 8)
            .is_none());
        // Non-critical removal cannot retire an active critical binding.
        assert!(reg.retire(&lock_topic.topic_key(), 8, false).is_none());
        assert!(reg.active("front_lock").is_some());
        // Critical removal succeeds.
        assert!(reg.retire(&lock_topic.topic_key(), 8, true).is_some());
        // Returning retired critical entity cannot downgrade to Switch either.
        assert!(reg
            .prepare(lock_topic.topic_key(), path, &switch_cfg, 8)
            .is_none());
    }

    #[test]
    fn inbound_availability_and_state_facts_are_tagged_external_untrusted() {
        let mut reg = RegistryState::default();
        let topic =
            DiscoveryTopic::parse("homeassistant/switch/lamp/config", "homeassistant").unwrap();
        let cfg = DiscoveryConfig::from_value(
            &topic,
            &json!({
                "unique_id": "lamp",
                "state_topic": "lamp/state",
                "availability_topic": "lamp/lwt",
            }),
        )
        .unwrap();
        let (emitted, accepted) = schemas::schemas_for_config(&cfg, true);
        reg.install(ActiveBinding {
            topic_key: topic.topic_key(),
            thing_id: ThingId::mint(),
            path: Path::new("/test/lamp").unwrap(),
            config: cfg,
            raw_command_topics: BTreeSet::new(),
            emitted,
            accepted,
            cached_state: Map::new(),
            availability: AvailabilityState::Unknown,
        });
        let principal = PrincipalId::new("/adapters/mqtt").unwrap();
        let avty_events = reg.events(
            &MqttMessage::new("lamp/lwt", b"online"),
            "online",
            &principal,
            true,
        );
        assert_eq!(avty_events.len(), 1);
        assert_eq!(avty_events[0].provenance().origin, Origin::ExternalUntrusted);

        let state_events = reg.events(
            &MqttMessage::new("lamp/state", b"ON"),
            "ON",
            &principal,
            true,
        );
        assert!(!state_events.is_empty());
        for ev in state_events {
            assert_eq!(ev.provenance().origin, Origin::ExternalUntrusted);
        }
    }
}
