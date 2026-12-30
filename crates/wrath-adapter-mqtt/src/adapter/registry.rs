//! Atomic ownership of discovery slots, subscription references and path tombstones.
use std::collections::VecDeque;

use super::*;

mod slot;
pub(super) use slot::ActiveBinding;
use slot::{MountSlot, NewBinding, SlotDelta, SlotError, SlotEvent, SlotView, Tombstone};

enum TasmotaLifecycle {
    PendingSensors(Vec<u8>),
    Configured {
        device: Box<TasmotaDevice>,
        sensors: Option<Vec<u8>>,
    },
}

/// Narrow boundary over the hub's synchronous mount calls so `mount_with` can be
/// exercised deterministically against partial-failure sequences in unit tests.
trait CoreMounts {
    fn register_thing(
        &mut self,
        path: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
    ) -> Result<ThingId, CoreError>;
    fn unmount_owned(&mut self, path: &Path) -> Result<ThingId, CoreError>;
    fn evict_owned(&mut self, path: &Path) -> Result<(), CoreError>;
    fn replace_hardware(
        &mut self,
        path: &Path,
        schemas: Option<(Vec<SchemaName>, Vec<SchemaName>)>,
    ) -> Result<ThingId, CoreError>;
}

impl CoreMounts for &AdapterContext {
    fn register_thing(
        &mut self,
        path: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
    ) -> Result<ThingId, CoreError> {
        AdapterContext::register_thing(self, path, emitted, accepted)
    }

    fn unmount_owned(&mut self, path: &Path) -> Result<ThingId, CoreError> {
        AdapterContext::unmount_owned(self, path)
    }

    fn evict_owned(&mut self, path: &Path) -> Result<(), CoreError> {
        AdapterContext::evict_owned(self, path)
    }

    fn replace_hardware(
        &mut self,
        path: &Path,
        schemas: Option<(Vec<SchemaName>, Vec<SchemaName>)>,
    ) -> Result<ThingId, CoreError> {
        match schemas {
            Some((emitted, accepted)) => {
                AdapterContext::replace_hardware_schemas(self, path, emitted, accepted)
            }
            None => AdapterContext::replace_hardware(self, path),
        }
        .map(|rep| rep.new_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathRole {
    Primary,
    Fallback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FreshPath {
    /// Primary `desired_path` is vacant locally; if another hub owner holds it
    /// (`PathAlreadyMounted`), try the `unique_id`-suffixed fallback once.
    Primary(Path),
    /// Already disambiguated with a `unique_id` suffix; never suffix again.
    Disambiguated(Path),
}

/// Exhaustive outcome of resolving a discovery candidate against [`RegistryState`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum MountDisposition {
    /// Updating the same `unique_id` and `topic_key` at its existing active path.
    UpdateActive { path: Path, current_id: ThingId },
    /// Re-activating the same `unique_id` and `topic_key` on a retired, still-mounted path.
    RestoreRetired { path: Path, retired_id: ThingId },
    /// Different `unique_id` taking a retired, still-mounted path (rotate identity first).
    ReplaceRetired { path: Path },
    /// Re-activating the same `unique_id` and `topic_key` on an unmounted tombstone path.
    RestoreUnmounted { path: Path },
    /// Different `unique_id` taking an unmounted tombstone path (register then rotate).
    ReplaceUnmounted { path: Path },
    /// New `unique_id` at a path guaranteed vacant in `RegistryState::mounts`.
    CreateFresh(FreshPath),
}

enum TombstoneAction {
    Restore,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RejectReason {
    TopicKeyIdentityChange,
    UniqueIdTakeover { owner_topic: String },
    CriticalDowngrade,
    CapacityReached,
    RetiredTakeover,
    PathCollision { path: Path },
    FallbackCriticalConflict,
}

enum RefreshError {
    /// `unmount_owned` failed; the path remains mounted with its prior schemas.
    UnmountFailed(CoreError),
    /// `unmount_owned` succeeded, then `register_thing` failed; the path is now unmounted.
    RegisterFailedAfterUnmount(CoreError),
}

#[derive(Clone, Copy)]
enum ReplaceRollback {
    KeepMounted,
    UnmountTransient,
}

enum AppliedDelta {
    None,
    Installed { unused: Vec<String> },
    Deactivated {
        binding: Box<ActiveBinding>,
        unused: Vec<String>,
    },
}

struct MountRequest<'a> {
    topic_key: &'a str,
    config: &'a DiscoveryConfig,
    emitted: &'a [SchemaName],
    accepted: &'a [SchemaName],
    limit: usize,
    retired_limit: usize,
}

fn disambiguated_path(desired_path: &Path, unique_id: &str) -> Result<Path, CoreError> {
    Path::new(format!(
        "{}-{}",
        desired_path.as_str(),
        crate::discovery::sanitize_segment(unique_id)
    ))
}

fn classify_tombstone(
    tombstone: &Tombstone,
    topic_key: &str,
    config: &DiscoveryConfig,
    role: PathRole,
) -> Result<TombstoneAction, RejectReason> {
    if tombstone.unique_id() == config.unique_id {
        if tombstone.topic_key() != topic_key {
            return Err(RejectReason::RetiredTakeover);
        }
        if tombstone.is_critical() && !config.component.is_critical() {
            return Err(RejectReason::CriticalDowngrade);
        }
        Ok(TombstoneAction::Restore)
    } else {
        if matches!(role, PathRole::Fallback)
            && tombstone.is_critical()
            && !config.component.is_critical()
        {
            return Err(RejectReason::FallbackCriticalConflict);
        }
        Ok(TombstoneAction::Replace)
    }
}

fn log_reject(reason: &RejectReason, topic_key: &str, unique_id: &str, limit: usize) {
    match reason {
        RejectReason::TopicKeyIdentityChange => {
            warn!(%topic_key, "remove the old MQTT discovery slot before changing its identity");
        }
        RejectReason::UniqueIdTakeover { owner_topic } => {
            warn!(
                unique_id = %unique_id,
                owner_topic = %owner_topic,
                attacker_topic = %topic_key,
                "rejecting MQTT discovery unique_id takeover from a different topic_key"
            );
        }
        RejectReason::CriticalDowngrade => {
            warn!(
                %topic_key,
                unique_id = %unique_id,
                "ignoring MQTT discovery update that downgrades a critical device"
            );
        }
        RejectReason::CapacityReached => {
            warn!(
                unique_id = %unique_id,
                limit,
                "rejecting MQTT discovery config: max_mounted_things cap reached"
            );
        }
        RejectReason::RetiredTakeover => {
            warn!(%unique_id, %topic_key, "rejecting retired MQTT unique_id takeover");
        }
        RejectReason::PathCollision { path } => {
            warn!(
                %unique_id,
                %topic_key,
                %path,
                "ignoring MQTT discovery config because its path is already used by another device"
            );
        }
        RejectReason::FallbackCriticalConflict => {
            warn!(
                %unique_id,
                %topic_key,
                "ignoring MQTT discovery config because its fallback path belongs to a retired critical device"
            );
        }
    }
}

/// Re-registers changed schemas under the remembered identity, distinguishing a
/// failed unmount (still mounted) from a failed re-register (now unmounted).
fn refresh_mounted<C: CoreMounts>(
    core: &mut C,
    path: &Path,
    current_id: ThingId,
    schemas_changed: bool,
    emitted: &[SchemaName],
    accepted: &[SchemaName],
) -> Result<ThingId, RefreshError> {
    if !schemas_changed {
        return Ok(current_id);
    }
    core.unmount_owned(path)
        .map_err(RefreshError::UnmountFailed)?;
    core.register_thing(path.clone(), emitted.to_vec(), accepted.to_vec())
        .map_err(RefreshError::RegisterFailedAfterUnmount)
}

/// Discovery is single-owner. Only a plan for an unclaimed or matching slot
/// may stage subscriptions and then install a mount.
pub(super) struct MountPlan<'a> {
    topic_key: String,
    desired_path: Path,
    config: &'a DiscoveryConfig,
    needed: Vec<String>,
    limit: usize,
}

impl MountPlan<'_> {
    pub(super) fn needed(&self) -> &[String] {
        &self.needed
    }
}

#[derive(Default)]
pub(super) struct RegistryState {
    /// Single source of truth for per-path slot state; mutated only via [`Self::apply_slot_event`].
    mounts: HashMap<Path, MountSlot>,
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
        self.mounts.get(self.by_unique_id.get(uid)?)?.active()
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
        self.mounts
            .get_mut(self.by_unique_id.get(uid)?)?
            .active_mut()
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
            if let Some(online) = binding.observe_availability(&msg.topic, raw_text) {
                out.push(Event::fact(
                    binding.thing_id(),
                    binding.path().clone(),
                    schemas::availability(),
                    json!({
                        "status": if online { AvailabilityStatus::Up } else { AvailabilityStatus::Down },
                        "unique_id": binding.config().unique_id,
                        "topic": msg.topic,
                    }),
                    principal.clone(),
                    Origin::ExternalUntrusted,
                ));
            }

            // 2. Component state topics, as legacy facts and standard traits.
            let thing_id = binding.thing_id();
            let path = binding.path().clone();
            let (config, cached_state) = binding.config_and_cache_mut();
            for projection in codec::decode_state(
                config,
                cached_state,
                &msg.topic,
                raw_text,
                msg.retain,
                legacy,
            ) {
                out.push(Event::fact(
                    thing_id,
                    path.clone(),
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
                topics.extend(policy::command_topics(binding.config()));
            }
        }
        topics
    }

    pub(super) fn is_critical_command_topic(&self, topic: &str) -> bool {
        self.mounted().any(|binding| {
            binding.is_critical()
                && policy::command_topics(binding.config())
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

    fn resolve_disposition(
        &self,
        topic_key: &str,
        desired_path: &Path,
        config: &DiscoveryConfig,
        limit: usize,
    ) -> Result<MountDisposition, RejectReason> {
        let unique_id = &config.unique_id;
        if let Some(uid) = self.topic_key_to_unique_id.get(topic_key) {
            if uid != unique_id {
                return Err(RejectReason::TopicKeyIdentityChange);
            }
        }
        // Prevent `unique_id` takeover from a different discovery topic slot.
        if let Some(existing) = self.active(unique_id) {
            if existing.topic_key() != topic_key {
                return Err(RejectReason::UniqueIdTakeover {
                    owner_topic: existing.topic_key().to_string(),
                });
            }
            if existing.is_critical() && !config.component.is_critical() {
                return Err(RejectReason::CriticalDowngrade);
            }
            return Ok(MountDisposition::UpdateActive {
                path: existing.path().clone(),
                current_id: existing.thing_id(),
            });
        }
        if self.by_unique_id.len() >= limit {
            return Err(RejectReason::CapacityReached);
        }
        self.resolve_path_slot(desired_path, topic_key, config, PathRole::Primary)
    }

    fn resolve_path_slot(
        &self,
        path: &Path,
        topic_key: &str,
        config: &DiscoveryConfig,
        role: PathRole,
    ) -> Result<MountDisposition, RejectReason> {
        match self.mounts.get(path).map(MountSlot::view) {
            None => {
                let fresh = match role {
                    PathRole::Primary => FreshPath::Primary(path.clone()),
                    PathRole::Fallback => FreshPath::Disambiguated(path.clone()),
                };
                Ok(MountDisposition::CreateFresh(fresh))
            }
            Some(SlotView::Active(other)) => match role {
                PathRole::Primary => {
                    if other.config().unique_id == config.unique_id {
                        return Err(RejectReason::PathCollision { path: path.clone() });
                    }
                    // Never call `register_thing` on a path already held by another active
                    // entity from this integration: the hub treats same-owner re-registration
                    // as additive and would reuse the existing `ThingId`.
                    let fallback = disambiguated_path(path, &config.unique_id)
                        .map_err(|_| RejectReason::PathCollision { path: path.clone() })?;
                    self.resolve_path_slot(&fallback, topic_key, config, PathRole::Fallback)
                }
                PathRole::Fallback => Err(RejectReason::PathCollision { path: path.clone() }),
            },
            Some(SlotView::Retired(retired) | SlotView::Rotated(retired)) => {
                match classify_tombstone(retired.tombstone(), topic_key, config, role)? {
                    TombstoneAction::Restore => Ok(MountDisposition::RestoreRetired {
                        path: path.clone(),
                        retired_id: retired.tombstone().thing_id(),
                    }),
                    TombstoneAction::Replace => {
                        Ok(MountDisposition::ReplaceRetired { path: path.clone() })
                    }
                }
            }
            Some(SlotView::Unmounted(tombstone)) => {
                match classify_tombstone(tombstone, topic_key, config, role)? {
                    TombstoneAction::Restore => {
                        Ok(MountDisposition::RestoreUnmounted { path: path.clone() })
                    }
                    TombstoneAction::Replace => {
                        Ok(MountDisposition::ReplaceUnmounted { path: path.clone() })
                    }
                }
            }
        }
    }

    pub(super) fn prepare<'a>(
        &self,
        topic_key: String,
        desired_path: Path,
        config: &'a DiscoveryConfig,
        limit: usize,
    ) -> Option<MountPlan<'a>> {
        if let Err(reason) = self.resolve_disposition(&topic_key, &desired_path, config, limit) {
            log_reject(&reason, &topic_key, &config.unique_id, limit);
            return None;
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
            limit,
        })
    }

    /// Commits `plan` against the hub. On failure, returns any MQTT topics released
    /// because an active binding became unmounted during a partial refresh failure.
    pub(super) fn mount(
        &mut self,
        ctx: &AdapterContext,
        plan: &MountPlan<'_>,
        raw_command_topics: BTreeSet<String>,
        legacy: bool,
        retired_limit: usize,
    ) -> Result<(ThingId, Path, Vec<String>, DiscoveryConfig), Vec<String>> {
        let mut core = ctx;
        self.mount_with(&mut core, plan, raw_command_topics, legacy, retired_limit)
    }

    fn mount_with<C: CoreMounts>(
        &mut self,
        core: &mut C,
        plan: &MountPlan<'_>,
        raw_command_topics: BTreeSet<String>,
        legacy: bool,
        retired_limit: usize,
    ) -> Result<(ThingId, Path, Vec<String>, DiscoveryConfig), Vec<String>> {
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
        let disposition = match self.resolve_disposition(
            &plan.topic_key,
            &plan.desired_path,
            &config,
            plan.limit,
        ) {
            Ok(disposition) => disposition,
            Err(reason) => {
                log_reject(&reason, &plan.topic_key, unique_id, plan.limit);
                return Err(Vec::new());
            }
        };

        let (emitted, accepted) = schemas::schemas_for_config(&config, legacy);
        let binding_is_critical = policy::is_critical_binding(&config, &emitted, &accepted);
        let req = MountRequest {
            topic_key: &plan.topic_key,
            config: &config,
            emitted: &emitted,
            accepted: &accepted,
            limit: plan.limit,
            retired_limit,
        };
        let (thing_id, final_path) = self.execute_disposition(core, disposition, &req)?;

        let mut unused = match self.apply_slot_event(
            &final_path,
            SlotEvent::CommitMount(Box::new(NewBinding {
                topic_key: plan.topic_key.clone(),
                thing_id,
                path: final_path.clone(),
                config: config.clone(),
                raw_command_topics,
                emitted,
                accepted,
            })),
        ) {
            Ok(AppliedDelta::Installed { unused }) => unused,
            Ok(AppliedDelta::None | AppliedDelta::Deactivated { .. }) | Err(_) => {
                warn!(path = %final_path, "Could not add an MQTT device to the hub");
                return Err(Vec::new());
            }
        };
        if binding_is_critical {
            unused.extend(self.strip_critical_topics_from_non_critical(
                core,
                &config,
                legacy,
                retired_limit,
            ));
        }
        Ok((thing_id, final_path, unused, config))
    }

    fn execute_disposition<C: CoreMounts>(
        &mut self,
        core: &mut C,
        disposition: MountDisposition,
        req: &MountRequest<'_>,
    ) -> Result<(ThingId, Path), Vec<String>> {
        match disposition {
            MountDisposition::UpdateActive { path, current_id } => {
                let schemas_changed = match self.mounts.get(&path).map(MountSlot::view) {
                    Some(SlotView::Active(existing)) => {
                        existing.emitted() != req.emitted || existing.accepted() != req.accepted
                    }
                    None
                    | Some(SlotView::Retired(_) | SlotView::Rotated(_) | SlotView::Unmounted(_)) => {
                        return Err(Vec::new());
                    }
                };
                match refresh_mounted(
                    core,
                    &path,
                    current_id,
                    schemas_changed,
                    req.emitted,
                    req.accepted,
                ) {
                    Ok(id) => Ok((id, path)),
                    Err(RefreshError::UnmountFailed(err)) => {
                        warn!(%err, "Could not update readings and controls for this MQTT device");
                        Err(Vec::new())
                    }
                    Err(RefreshError::RegisterFailedAfterUnmount(err)) => {
                        let released =
                            self.record_unmounted_after_failure(core, &path, req.retired_limit);
                        warn!(%err, "Could not update readings and controls for this MQTT device");
                        Err(released)
                    }
                }
            }
            MountDisposition::RestoreRetired { path, retired_id } => {
                let schemas_changed = match self.mounts.get(&path).map(MountSlot::view) {
                    Some(SlotView::Rotated(rotated)) => {
                        let changed =
                            rotated.emitted() != req.emitted || rotated.accepted() != req.accepted;
                        if changed {
                            // The slot already holds an unused rotated placeholder; swap its
                            // schemas atomically so a live alias is never promoted on unmount.
                            return self.replace_mounted_slot(
                                core,
                                path,
                                true,
                                ReplaceRollback::KeepMounted,
                                req,
                            );
                        }
                        return Ok((retired_id, path));
                    }
                    Some(SlotView::Retired(retired)) => {
                        retired.emitted() != req.emitted || retired.accepted() != req.accepted
                    }
                    None | Some(SlotView::Active(_) | SlotView::Unmounted(_)) => {
                        return Err(Vec::new());
                    }
                };
                match refresh_mounted(
                    core,
                    &path,
                    retired_id,
                    schemas_changed,
                    req.emitted,
                    req.accepted,
                ) {
                    Ok(id) => Ok((id, path)),
                    Err(RefreshError::UnmountFailed(err)) => {
                        warn!(%err, "Could not update readings and controls for the returning MQTT device");
                        Err(Vec::new())
                    }
                    Err(RefreshError::RegisterFailedAfterUnmount(err)) => {
                        let released =
                            self.record_unmounted_after_failure(core, &path, req.retired_limit);
                        warn!(%err, "Could not update readings and controls for the returning MQTT device");
                        Err(released)
                    }
                }
            }
            MountDisposition::ReplaceRetired { path } => {
                let schemas_changed = match self.mounts.get(&path).map(MountSlot::view) {
                    Some(SlotView::Retired(retired) | SlotView::Rotated(retired)) => {
                        retired.emitted() != req.emitted || retired.accepted() != req.accepted
                    }
                    None | Some(SlotView::Active(_) | SlotView::Unmounted(_)) => {
                        return Err(Vec::new());
                    }
                };
                self.replace_mounted_slot(
                    core,
                    path,
                    schemas_changed,
                    ReplaceRollback::KeepMounted,
                    req,
                )
            }
            MountDisposition::RestoreUnmounted { path } => {
                match core.register_thing(path.clone(), req.emitted.to_vec(), req.accepted.to_vec())
                {
                    Ok(id) => Ok((id, path)),
                    Err(err) => {
                        warn!(%err, "Could not update readings and controls for the returning MQTT device");
                        Err(Vec::new())
                    }
                }
            }
            MountDisposition::ReplaceUnmounted { path } => {
                // Remount the remembered identity with empty schemas so a failed rotation
                // never attaches the incoming device's schemas or criticality to the old ID.
                let remounted_id = match core.register_thing(path.clone(), Vec::new(), Vec::new()) {
                    Ok(id) => id,
                    Err(err) => {
                        warn!(path = %path, error = %err, "failed to replace retired MQTT path");
                        return Err(Vec::new());
                    }
                };
                if self
                    .apply_slot_event(
                        &path,
                        SlotEvent::RemountedBeforeReplace {
                            thing_id: remounted_id,
                        },
                    )
                    .is_err()
                {
                    let _ = core.unmount_owned(&path);
                    warn!(path = %path, "failed to replace retired MQTT path");
                    return Err(Vec::new());
                }
                let schemas_changed = !req.emitted.is_empty() || !req.accepted.is_empty();
                self.replace_mounted_slot(
                    core,
                    path,
                    schemas_changed,
                    ReplaceRollback::UnmountTransient,
                    req,
                )
            }
            MountDisposition::CreateFresh(FreshPath::Primary(path)) => {
                match core.register_thing(path.clone(), req.emitted.to_vec(), req.accepted.to_vec())
                {
                    Ok(tid) => Ok((tid, path)),
                    Err(CoreError::PathAlreadyMounted(_)) => {
                        let Ok(fallback) = disambiguated_path(&path, &req.config.unique_id) else {
                            warn!(path = %path, "Could not add an MQTT device to the hub");
                            return Err(Vec::new());
                        };
                        let fallback_disp = match self.resolve_path_slot(
                            &fallback,
                            req.topic_key,
                            req.config,
                            PathRole::Fallback,
                        ) {
                            Ok(disp) => disp,
                            Err(reason) => {
                                log_reject(
                                    &reason,
                                    req.topic_key,
                                    &req.config.unique_id,
                                    req.limit,
                                );
                                return Err(Vec::new());
                            }
                        };
                        self.execute_disposition(core, fallback_disp, req)
                    }
                    Err(err) => {
                        warn!(path = %path, error = %err, "Could not add an MQTT device to the hub");
                        Err(Vec::new())
                    }
                }
            }
            MountDisposition::CreateFresh(FreshPath::Disambiguated(path)) => {
                match core.register_thing(path.clone(), req.emitted.to_vec(), req.accepted.to_vec())
                {
                    Ok(tid) => Ok((tid, path)),
                    Err(err) => {
                        warn!(path = %path, error = %err, "Could not add an MQTT device to the hub");
                        Err(Vec::new())
                    }
                }
            }
        }
    }

    /// Rotates a mounted tombstone's hub identity via `replace_hardware` (Invariant 1) and
    /// atomically installs changed schemas on the new `ThingId` without unmounting, so live
    /// aliases stay bound to the replacement instead of being promoted and detached.
    fn replace_mounted_slot<C: CoreMounts>(
        &mut self,
        core: &mut C,
        path: Path,
        schemas_changed: bool,
        rollback: ReplaceRollback,
        req: &MountRequest<'_>,
    ) -> Result<(ThingId, Path), Vec<String>> {
        let schemas = schemas_changed.then(|| (req.emitted.to_vec(), req.accepted.to_vec()));
        let new_id = match core.replace_hardware(&path, schemas) {
            Ok(id) => id,
            Err(err) => {
                if matches!(rollback, ReplaceRollback::UnmountTransient)
                    && core.unmount_owned(&path).is_ok()
                {
                    let _ = self.apply_slot_event(&path, SlotEvent::UnmountedOnRefreshFailure);
                }
                warn!(path = %path, error = %err, "failed to replace retired MQTT path");
                return Err(Vec::new());
            }
        };
        if self
            .apply_slot_event(&path, SlotEvent::HardwareReplaced { new_id })
            .is_err()
        {
            if matches!(rollback, ReplaceRollback::UnmountTransient)
                && core.unmount_owned(&path).is_ok()
            {
                let _ = self.apply_slot_event(&path, SlotEvent::UnmountedOnRefreshFailure);
            }
            warn!(path = %path, "failed to replace retired MQTT path");
            return Err(Vec::new());
        }
        Ok((new_id, path))
    }

    fn strip_critical_topics_from_non_critical<C: CoreMounts>(
        &mut self,
        core: &mut C,
        critical_config: &DiscoveryConfig,
        legacy: bool,
        retired_limit: usize,
    ) -> Vec<String> {
        let owned: BTreeSet<String> = policy::command_topics(critical_config).into_iter().collect();
        if owned.is_empty() {
            return Vec::new();
        }
        let critical_uid = &critical_config.unique_id;
        let paths: Vec<Path> = self.by_unique_id.values().cloned().collect();
        let mut released = Vec::new();
        for path in paths {
            let (uid, old_id, new_emitted, new_accepted, schemas_changed) = {
                let Some(binding) = self.mounts.get_mut(&path).and_then(MountSlot::active_mut)
                else {
                    continue;
                };
                if binding.config().unique_id == *critical_uid || binding.is_critical() {
                    continue;
                }
                let removed = binding.strip_command_topics(&owned);
                if removed.is_empty() {
                    continue;
                }
                let uid = binding.config().unique_id.clone();
                for (field, topic) in &removed {
                    warn!(
                        unique_id = %uid,
                        critical_unique_id = %critical_uid,
                        %field,
                        %topic,
                        "removing MQTT command topic now owned by a critical device"
                    );
                }
                let (new_emitted, new_accepted) =
                    schemas::schemas_for_config(binding.config(), legacy);
                let schemas_changed =
                    new_emitted != binding.emitted() || new_accepted != binding.accepted();
                (
                    uid,
                    binding.thing_id(),
                    new_emitted,
                    new_accepted,
                    schemas_changed,
                )
            };
            if !schemas_changed {
                continue;
            }
            match refresh_mounted(core, &path, old_id, true, &new_emitted, &new_accepted) {
                Ok(new_id) => {
                    let _ = self.apply_slot_event(
                        &path,
                        SlotEvent::CommitRefresh {
                            unique_id: uid,
                            thing_id: new_id,
                            emitted: new_emitted,
                            accepted: new_accepted,
                        },
                    );
                }
                Err(RefreshError::UnmountFailed(err)) => {
                    warn!(
                        unique_id = %uid,
                        error = %err,
                        "could not refresh controls after removing a conflicting MQTT command topic"
                    );
                }
                Err(RefreshError::RegisterFailedAfterUnmount(err)) => {
                    released.extend(self.record_unmounted_after_failure(
                        core,
                        &path,
                        retired_limit,
                    ));
                    warn!(
                        unique_id = %uid,
                        error = %err,
                        "could not refresh controls after removing a conflicting MQTT command topic"
                    );
                }
            }
        }
        released
    }

    fn record_unmounted_after_failure<C: CoreMounts>(
        &mut self,
        core: &mut C,
        path: &Path,
        retired_limit: usize,
    ) -> Vec<String> {
        match self.apply_slot_event(path, SlotEvent::UnmountedOnRefreshFailure) {
            Ok(AppliedDelta::Deactivated { unused, .. }) => {
                self.evict_excess_tombstones(core, retired_limit);
                unused
            }
            Ok(AppliedDelta::None | AppliedDelta::Installed { .. }) | Err(_) => Vec::new(),
        }
    }

    fn evict_excess_tombstones<C: CoreMounts>(&mut self, core: &mut C, retired_limit: usize) {
        let cap = retired_limit.max(1);
        while self.retired_order.len() > cap {
            let Some(oldest) = self.retired_order.front().cloned() else {
                break;
            };
            if !self.evict_tombstone(core, &oldest) {
                // Fail closed: keep the tombstone and its provenance until its hub
                // identity has been unmounted and durably forgotten.
                break;
            }
        }
    }

    /// Unmounts (if still mounted) and durably forgets a tombstone's remembered hub identity in a
    /// single launch-guarded call before dropping it locally. Because the path's identity is
    /// removed from the hub and its journals atomically before returning, shutdown cannot split
    /// unmount from forget and a later device at `path` (even after a restart) mints a fresh
    /// `ThingId` stamped at registration time without affecting unrelated returning paths.
    /// Returns `true` iff `path` is no longer a tracked tombstone.
    fn evict_tombstone<C: CoreMounts>(&mut self, core: &mut C, path: &Path) -> bool {
        let was_mounted = match self.mounts.get(path).map(MountSlot::view) {
            Some(SlotView::Retired(_) | SlotView::Rotated(_)) => true,
            Some(SlotView::Unmounted(_)) => false,
            None | Some(SlotView::Active(_)) => {
                self.retired_order.retain(|p| p != path);
                return true;
            }
        };
        if let Err(err) = core.evict_owned(path) {
            warn!(path = %path, error = %err, "could not retire old MQTT device path; keeping history");
            return false;
        }
        if was_mounted
            && self
                .apply_slot_event(path, SlotEvent::UnmountedOnRefreshFailure)
                .is_err()
        {
            return false;
        }
        self.apply_slot_event(path, SlotEvent::EvictForgotten).is_ok()
    }

    /// Sole mutator for `self.mounts` and its derived secondary indices.
    fn apply_slot_event(
        &mut self,
        path: &Path,
        event: SlotEvent,
    ) -> Result<AppliedDelta, SlotError> {
        let current = self.mounts.remove(path);
        let outcome = slot::step(current, event);
        if let Some(next) = outcome.next {
            self.mounts.insert(path.clone(), next);
        }
        match outcome.result? {
            SlotDelta::None => Ok(AppliedDelta::None),
            SlotDelta::Installed {
                previous,
                was_tombstone,
            } => {
                let binding = self
                    .mounts
                    .get(path)
                    .and_then(MountSlot::active)
                    .expect("Installed delta always leaves an Active slot");
                let uid = binding.config().unique_id.clone();
                let topic_key = binding.topic_key().to_string();
                let thing_id = binding.thing_id();
                let topics = binding.config().subscribed_topics();
                let unused = if let Some(old) = previous {
                    self.thing_id_to_unique_id.remove(&old.thing_id());
                    self.by_unique_id.remove(&old.config().unique_id);
                    self.topic_key_to_unique_id.remove(old.topic_key());
                    self.release(&old, &topics)
                } else {
                    Vec::new()
                };
                if was_tombstone {
                    self.retired_order.retain(|p| p != path);
                }
                for topic in topics {
                    let refs = self.mqtt_topic_refs.entry(topic).or_default();
                    if !refs.contains(&uid) {
                        refs.push(uid.clone());
                    }
                }
                self.topic_key_to_unique_id.insert(topic_key, uid.clone());
                self.thing_id_to_unique_id.insert(thing_id, uid.clone());
                self.by_unique_id.insert(uid, path.clone());
                Ok(AppliedDelta::Installed { unused })
            }
            SlotDelta::Refreshed {
                unique_id,
                old_id,
                new_id,
            } => {
                if new_id != old_id {
                    self.thing_id_to_unique_id.remove(&old_id);
                    self.thing_id_to_unique_id.insert(new_id, unique_id);
                }
                Ok(AppliedDelta::None)
            }
            SlotDelta::Deactivated(binding) => {
                self.topic_key_to_unique_id.remove(binding.topic_key());
                self.by_unique_id.remove(&binding.config().unique_id);
                self.thing_id_to_unique_id.remove(&binding.thing_id());
                let unused = self.release(&binding, &[]);
                self.retired_order.retain(|p| p != path);
                self.retired_order.push_back(path.clone());
                Ok(AppliedDelta::Deactivated { binding, unused })
            }
            SlotDelta::Evicted => {
                self.retired_order.retain(|p| p != path);
                Ok(AppliedDelta::None)
            }
        }
    }

    fn release(&mut self, binding: &ActiveBinding, keep: &[String]) -> Vec<String> {
        let mut unused = Vec::new();
        for topic in binding.config().subscribed_topics() {
            if keep.contains(&topic) {
                continue;
            }
            if let Some(refs) = self.mqtt_topic_refs.get_mut(&topic) {
                refs.retain(|uid| uid != &binding.config().unique_id);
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
        ctx: &AdapterContext,
        key: &str,
        limit: usize,
        allow_critical: bool,
    ) -> Option<(ActiveBinding, Vec<String>)> {
        let mut core = ctx;
        self.retire_with(&mut core, key, limit, allow_critical)
    }

    fn retire_with<C: CoreMounts>(
        &mut self,
        core: &mut C,
        key: &str,
        limit: usize,
        allow_critical: bool,
    ) -> Option<(ActiveBinding, Vec<String>)> {
        let uid = self.topic_key_to_unique_id.get(key)?;
        let path = self.by_unique_id.get(uid)?.clone();
        match self.apply_slot_event(&path, SlotEvent::Retire { allow_critical }) {
            Ok(AppliedDelta::Deactivated { binding, unused }) => {
                self.evict_excess_tombstones(core, limit);
                Some((*binding, unused))
            }
            Err(SlotError::CriticalRetireDenied) => {
                if let Some(existing) = self.mounts.get(&path).and_then(MountSlot::active) {
                    warn!(
                        topic_key = %key,
                        component = existing.config().component.as_str(),
                        "ignoring removal of a critical MQTT device from a non-critical discovery topic"
                    );
                }
                None
            }
            Ok(AppliedDelta::None | AppliedDelta::Installed { .. }) | Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type SchemaRecord = (ThingId, Vec<SchemaName>, Vec<SchemaName>);

    /// Deterministic model of `wrath-core`'s same-owner `register_known`,
    /// `unmount_owned_path`, and `replace_owned_hardware` semantics.
    #[derive(Default)]
    struct FakeCore {
        mounted: HashMap<Path, SchemaRecord>,
        known: HashMap<Path, ThingId>,
        known_since: HashMap<Path, u64>,
        mounted_since: HashMap<Path, u64>,
        clock: u64,
        foreign: BTreeSet<Path>,
        register_calls: Vec<Path>,
        schema_log: Vec<SchemaRecord>,
        fail_next_unmount: bool,
        fail_next_register: bool,
        fail_next_replace: bool,
        fail_next_evict: bool,
    }

    impl CoreMounts for FakeCore {
        fn register_thing(
            &mut self,
            path: Path,
            emitted: Vec<SchemaName>,
            accepted: Vec<SchemaName>,
        ) -> Result<ThingId, CoreError> {
            self.register_calls.push(path.clone());
            if std::mem::take(&mut self.fail_next_register) {
                return Err(CoreError::Denied("stopped".into()));
            }
            if self.foreign.contains(&path) {
                return Err(CoreError::PathAlreadyMounted(path.to_string()));
            }
            self.clock += 1;
            let now = self.clock;
            // Matches `KernelPathState::register_known`: same-owner re-registration
            // is additive and returns the existing `ThingId`.
            if let Some((id, cur_emitted, cur_accepted)) = self.mounted.get_mut(&path) {
                self.schema_log
                    .push((*id, emitted.clone(), accepted.clone()));
                for s in emitted {
                    if !cur_emitted.contains(&s) {
                        cur_emitted.push(s);
                    }
                }
                for s in accepted {
                    if !cur_accepted.contains(&s) {
                        cur_accepted.push(s);
                    }
                }
                return Ok(*id);
            }
            let id = *self.known.entry(path.clone()).or_insert_with(ThingId::mint);
            let since = *self.known_since.entry(path.clone()).or_insert(now);
            self.mounted_since.insert(path.clone(), since.min(now));
            self.schema_log
                .push((id, emitted.clone(), accepted.clone()));
            self.mounted.insert(path, (id, emitted, accepted));
            Ok(id)
        }

        fn unmount_owned(&mut self, path: &Path) -> Result<ThingId, CoreError> {
            if std::mem::take(&mut self.fail_next_unmount) {
                return Err(CoreError::Denied("stopped".into()));
            }
            let removed = self
                .mounted
                .remove(path)
                .map(|(id, _, _)| id)
                .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
            self.mounted_since.remove(path);
            Ok(removed)
        }

        fn evict_owned(&mut self, path: &Path) -> Result<(), CoreError> {
            if std::mem::take(&mut self.fail_next_evict) {
                return Err(CoreError::Denied("stopped".into()));
            }
            if self.foreign.contains(path) {
                return Err(CoreError::Denied("foreign".into()));
            }
            self.mounted.remove(path);
            self.mounted_since.remove(path);
            self.known.remove(path);
            self.known_since.remove(path);
            Ok(())
        }

        fn replace_hardware(
            &mut self,
            path: &Path,
            schemas: Option<(Vec<SchemaName>, Vec<SchemaName>)>,
        ) -> Result<ThingId, CoreError> {
            if std::mem::take(&mut self.fail_next_replace) {
                return Err(CoreError::Denied("stopped".into()));
            }
            let entry = self
                .mounted
                .get_mut(path)
                .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
            self.clock += 1;
            let now = self.clock;
            let new_id = entry.0.mint_replacement();
            entry.0 = new_id;
            if let Some((emitted, accepted)) = schemas {
                self.schema_log
                    .push((new_id, emitted.clone(), accepted.clone()));
                entry.1 = emitted;
                entry.2 = accepted;
            }
            self.known.insert(path.clone(), new_id);
            self.known_since.insert(path.clone(), now);
            self.mounted_since.insert(path.clone(), now);
            Ok(new_id)
        }
    }

    #[derive(Default)]
    struct RecordedJournal {
        // LOCK-JUSTIFICATION: synchronous `IdentityJournal::record` trait boundary in unit tests.
        entries: parking_lot::Mutex<std::collections::BTreeMap<Path, wrath_core::KnownThing>>,
        fail_deletes: std::sync::atomic::AtomicBool,
    }

    impl wrath_core::IdentityJournal for RecordedJournal {
        fn record(
            &self,
            path: &Path,
            known: Option<&wrath_core::KnownThing>,
        ) -> Result<(), CoreError> {
            if known.is_none() && self.fail_deletes.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(CoreError::Adapter(
                    "simulated journal delete failure".into(),
                ));
            }
            let mut entries = self.entries.lock();
            match known {
                Some(known) => {
                    entries.insert(path.clone(), known.clone());
                }
                None => {
                    entries.remove(path);
                }
            }
            Ok(())
        }
    }

    impl RecordedJournal {
        fn stored(&self) -> Vec<(Path, wrath_core::KnownThing)> {
            self.entries
                .lock()
                .iter()
                .map(|(p, k)| (p.clone(), k.clone()))
                .collect()
        }
    }

    struct RealCore {
        tree: wrath_core::PathTree,
        owner: PrincipalId,
        journal: Arc<RecordedJournal>,
    }

    impl RealCore {
        fn new() -> Self {
            Self::with_journal(Arc::new(RecordedJournal::default()))
        }

        fn with_journal(journal: Arc<RecordedJournal>) -> Self {
            let tree = wrath_core::PathTree::new();
            for (path, known) in journal.stored() {
                tree.remember(path, known);
            }
            tree.set_identity_journal(Arc::clone(&journal) as Arc<dyn wrath_core::IdentityJournal>);
            Self {
                tree,
                owner: PrincipalId::new("/adapters/mqtt").unwrap(),
                journal,
            }
        }
    }

    impl CoreMounts for RealCore {
        fn register_thing(
            &mut self,
            path: Path,
            emitted: Vec<SchemaName>,
            accepted: Vec<SchemaName>,
        ) -> Result<ThingId, CoreError> {
            self.tree
                .register_owned(path, emitted, accepted, self.owner.clone())
        }

        fn unmount_owned(&mut self, path: &Path) -> Result<ThingId, CoreError> {
            self.tree
                .unmount_owned_path(path, &self.owner)
                .map(|(id, _)| id)
        }

        fn evict_owned(&mut self, path: &Path) -> Result<(), CoreError> {
            self.tree.evict_owned_path(path, &self.owner).map(|_| ())
        }

        fn replace_hardware(
            &mut self,
            path: &Path,
            schemas: Option<(Vec<SchemaName>, Vec<SchemaName>)>,
        ) -> Result<ThingId, CoreError> {
            match schemas {
                Some((emitted, accepted)) => self.tree.replace_owned_hardware_schemas(
                    path,
                    &self.owner,
                    emitted,
                    accepted,
                ),
                None => self.tree.replace_owned_hardware(path, &self.owner),
            }
            .map(|rep| rep.new_id)
        }
    }

    fn assert_invariants(reg: &RegistryState) {
        let mut active_count = 0usize;
        let mut tombstone_count = 0usize;
        for (path, slot) in &reg.mounts {
            match slot.view() {
                SlotView::Active(b) => {
                    active_count += 1;
                    let uid = &b.config().unique_id;
                    assert_eq!(b.path(), path);
                    assert_eq!(reg.by_unique_id.get(uid), Some(path));
                    assert_eq!(reg.topic_key_to_unique_id.get(b.topic_key()), Some(uid));
                    assert_eq!(reg.thing_id_to_unique_id.get(&b.thing_id()), Some(uid));
                    for t in b.config().subscribed_topics() {
                        assert!(reg.mqtt_topic_refs[&t].contains(uid));
                    }
                }
                SlotView::Retired(_) | SlotView::Rotated(_) | SlotView::Unmounted(_) => {
                    tombstone_count += 1;
                    assert!(reg.retired_order.contains(path));
                }
            }
        }
        assert_eq!(reg.by_unique_id.len(), active_count);
        assert_eq!(reg.topic_key_to_unique_id.len(), active_count);
        assert_eq!(reg.thing_id_to_unique_id.len(), active_count);
        assert_eq!(reg.retired_order.len(), tombstone_count);
        for refs in reg.mqtt_topic_refs.values() {
            assert!(!refs.is_empty());
            for uid in refs {
                assert!(reg.active(uid).is_some());
            }
        }
    }

    fn install_direct(reg: &mut RegistryState, binding: NewBinding) {
        let path = binding.path.clone();
        assert!(reg
            .apply_slot_event(&path, SlotEvent::CommitMount(Box::new(binding)))
            .is_ok());
    }

    fn parse_cfg(raw_topic: &str, payload: Value) -> (DiscoveryTopic, DiscoveryConfig) {
        let topic = DiscoveryTopic::parse(raw_topic, "homeassistant").unwrap();
        let cfg = DiscoveryConfig::from_value(&topic, &payload).unwrap();
        (topic, cfg)
    }

    fn mount_one<C: CoreMounts>(
        reg: &mut RegistryState,
        core: &mut C,
        topic: &DiscoveryTopic,
        cfg: &DiscoveryConfig,
        desired: Path,
    ) -> Result<(ThingId, Path, Vec<String>, DiscoveryConfig), Vec<String>> {
        let plan = reg
            .prepare(topic.topic_key(), desired, cfg, 16)
            .ok_or_else(Vec::new)?;
        reg.mount_with(core, &plan, BTreeSet::new(), true, 16)
    }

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
            NewBinding {
                config,
                raw_command_topics: BTreeSet::new(),
                path: Path::new("/test/unit").unwrap(),
                topic_key: topic.topic_key(),
                thing_id: ThingId::mint(),
                emitted: vec![],
                accepted: vec![],
            }
        };
        let old = binding(&["a"]);
        let id = old.thing_id;
        install_direct(&mut reg, old);
        assert_eq!(
            reg.active_mut("unit")
                .unwrap()
                .observe_availability("a", "online"),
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
        install_direct(&mut reg, next);
        assert!(reg.by_thing(&id).is_none());
        let current = reg.active_mut("unit").unwrap();
        assert_eq!(current.available(), None);
        assert_eq!(current.observe_availability("a", "online"), Some(false));
        assert_eq!(current.observe_availability("b", "online"), Some(true));
        let mut core = FakeCore::default();
        let (removed, _) = reg
            .retire_with(&mut core, &topic.topic_key(), 1, false)
            .unwrap();
        assert!(reg.by_thing(&removed.thing_id()).is_none());
        assert!(reg.topics().is_empty());
        assert_eq!(reg.mounted().count(), 0);
        assert_invariants(&reg);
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
        let (lock_topic, lock_cfg) = parse_cfg(
            "homeassistant/lock/front/config",
            json!({
                "unique_id": "front_lock",
                "state_topic": "door/state",
                "command_topic": "door/set",
            }),
        );
        let path = Path::new("/test/front_lock").unwrap();
        let (emitted, accepted) = schemas::schemas_for_config(&lock_cfg, true);
        install_direct(
            &mut reg,
            NewBinding {
                topic_key: lock_topic.topic_key(),
                thing_id: ThingId::mint(),
                path: path.clone(),
                config: lock_cfg,
                raw_command_topics: BTreeSet::new(),
                emitted,
                accepted,
            },
        );

        let (_, switch_cfg) = parse_cfg(
            "homeassistant/switch/front/config",
            json!({
                "unique_id": "front_lock",
                "state_topic": "door/state",
                "command_topic": "door/set",
            }),
        );

        // Same topic_key downgrade from Lock to Switch is rejected.
        assert!(reg
            .prepare(lock_topic.topic_key(), path.clone(), &switch_cfg, 8)
            .is_none());
        let mut core = FakeCore::default();
        // Non-critical removal cannot retire an active critical binding.
        assert!(reg
            .retire_with(&mut core, &lock_topic.topic_key(), 8, false)
            .is_none());
        assert!(reg.active("front_lock").is_some());
        // Critical removal succeeds.
        assert!(reg
            .retire_with(&mut core, &lock_topic.topic_key(), 8, true)
            .is_some());
        // Returning retired critical entity cannot downgrade to Switch either.
        assert!(reg
            .prepare(lock_topic.topic_key(), path, &switch_cfg, 8)
            .is_none());
        assert_invariants(&reg);
    }

    #[test]
    fn inbound_availability_and_state_facts_are_tagged_external_untrusted() {
        let mut reg = RegistryState::default();
        let (topic, cfg) = parse_cfg(
            "homeassistant/switch/lamp/config",
            json!({
                "unique_id": "lamp",
                "state_topic": "lamp/state",
                "availability_topic": "lamp/lwt",
            }),
        );
        let (emitted, accepted) = schemas::schemas_for_config(&cfg, true);
        install_direct(
            &mut reg,
            NewBinding {
                topic_key: topic.topic_key(),
                thing_id: ThingId::mint(),
                path: Path::new("/test/lamp").unwrap(),
                config: cfg,
                raw_command_topics: BTreeSet::new(),
                emitted,
                accepted,
            },
        );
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

    #[test]
    fn active_path_collision_disambiguates_and_never_reuses_thing_id() {
        let mut reg = RegistryState::default();
        let mut core = FakeCore::default();
        let prefix = Path::new("/adapters/mqtt").unwrap();

        let (lock_topic, lock_cfg) = parse_cfg(
            "homeassistant/lock/door/front/config",
            json!({
                "unique_id": "lock_1",
                "state_topic": "door/lock/state",
                "command_topic": "door/lock/set",
            }),
        );
        let (sw_topic, sw_cfg) = parse_cfg(
            "homeassistant/switch/door/front/config",
            json!({
                "unique_id": "sw_1",
                "state_topic": "door/sw/state",
                "command_topic": "door/sw/set",
            }),
        );
        let lock_desired = lock_cfg.derive_thing_path(&prefix, &lock_topic);
        let sw_desired = sw_cfg.derive_thing_path(&prefix, &sw_topic);
        assert_eq!(lock_desired, sw_desired);

        let (lock_id, lock_path, _, _) =
            mount_one(&mut reg, &mut core, &lock_topic, &lock_cfg, lock_desired.clone()).unwrap();
        core.register_calls.clear();

        let (sw_id, sw_path, _, _) =
            mount_one(&mut reg, &mut core, &sw_topic, &sw_cfg, sw_desired.clone()).unwrap();
        assert_ne!(lock_id, sw_id);
        assert_eq!(lock_path.as_str(), "/adapters/mqtt/door/front");
        assert_eq!(sw_path.as_str(), "/adapters/mqtt/door/front-sw_1");
        // `register_thing` was never called on the lock's active path.
        assert_eq!(core.register_calls, vec![sw_path.clone()]);
        assert!(!core.mounted[&lock_path]
            .2
            .contains(&SchemaName::parse("switch@1").unwrap()));
        assert_eq!(reg.active("lock_1").unwrap().thing_id(), lock_id);
        assert_eq!(reg.active("sw_1").unwrap().thing_id(), sw_id);
        assert_invariants(&reg);

        // Retiring and re-announcing sw_1 restores its disambiguated slot and ThingId.
        assert!(reg
            .retire_with(&mut core, &sw_topic.topic_key(), 16, false)
            .is_some());
        assert_invariants(&reg);
        let (sw_id_back, sw_path_back, _, _) =
            mount_one(&mut reg, &mut core, &sw_topic, &sw_cfg, sw_desired).unwrap();
        assert_eq!(sw_id_back, sw_id);
        assert_eq!(sw_path_back, sw_path);
        assert_invariants(&reg);

        // If the fallback path is also Active(other), reject without calling register_thing.
        let (blocker_topic, blocker_cfg) = parse_cfg(
            "homeassistant/lock/door/front-sw_2/config",
            json!({
                "unique_id": "lock_blocker",
                "state_topic": "door/b/state",
                "command_topic": "door/b/set",
            }),
        );
        let blocker_path = blocker_cfg.derive_thing_path(&prefix, &blocker_topic);
        assert_eq!(blocker_path.as_str(), "/adapters/mqtt/door/front-sw_2");
        mount_one(&mut reg, &mut core, &blocker_topic, &blocker_cfg, blocker_path).unwrap();

        let (_, sw2_cfg) = parse_cfg(
            "homeassistant/switch/door/front/config",
            json!({
                "unique_id": "sw_2",
                "state_topic": "door/sw2/state",
            }),
        );
        // Use a distinct topic_key that still collides on `lock_desired`.
        core.register_calls.clear();
        assert!(reg
            .prepare("homeassistant/sensor/door/front".into(), lock_desired.clone(), &sw2_cfg, 16)
            .is_none());
        assert!(core.register_calls.is_empty());

        // Even after retiring the critical blocker, a non-critical fallback cannot take it.
        assert!(reg
            .retire_with(&mut core, &blocker_topic.topic_key(), 16, true)
            .is_some());
        assert!(reg
            .prepare("homeassistant/sensor/door/front".into(), lock_desired, &sw2_cfg, 16)
            .is_none());
        assert_invariants(&reg);
    }

    #[test]
    fn foreign_owner_collision_does_not_overwrite_active_fallback() {
        let mut reg = RegistryState::default();
        let mut core = FakeCore::default();
        let primary = Path::new("/adapters/mqtt/room/lamp").unwrap();
        let fallback = Path::new("/adapters/mqtt/room/lamp-sw_new").unwrap();
        core.foreign.insert(primary.clone());

        let (owner_topic, owner_cfg) = parse_cfg(
            "homeassistant/switch/room/lamp-sw_new/config",
            json!({ "unique_id": "existing", "state_topic": "room/existing" }),
        );
        let (owner_id, _, _, _) =
            mount_one(&mut reg, &mut core, &owner_topic, &owner_cfg, fallback.clone()).unwrap();
        core.register_calls.clear();

        let (new_topic, new_cfg) = parse_cfg(
            "homeassistant/switch/room/lamp/config",
            json!({ "unique_id": "sw_new", "state_topic": "room/new" }),
        );
        assert!(mount_one(&mut reg, &mut core, &new_topic, &new_cfg, primary.clone()).is_err());
        assert_eq!(core.register_calls, vec![primary]);
        assert_eq!(reg.active("existing").unwrap().thing_id(), owner_id);
        assert!(reg.active("sw_new").is_none());
        assert_invariants(&reg);
    }

    #[test]
    fn update_active_refresh_failures_keep_slot_consistent_with_core() {
        let mut reg = RegistryState::default();
        let mut core = FakeCore::default();
        let path = Path::new("/adapters/mqtt/switch/plug").unwrap();
        let (topic, cfg_ro) = parse_cfg(
            "homeassistant/switch/plug/config",
            json!({ "unique_id": "plug", "state_topic": "plug/state" }),
        );
        let (_, cfg_rw) = parse_cfg(
            "homeassistant/switch/plug/config",
            json!({
                "unique_id": "plug",
                "state_topic": "plug/state",
                "command_topic": "plug/set",
            }),
        );
        let (id, _, _, _) = mount_one(&mut reg, &mut core, &topic, &cfg_ro, path.clone()).unwrap();

        // 1. `unmount_owned` fails -> binding remains Active with prior schemas.
        core.fail_next_unmount = true;
        let released = mount_one(&mut reg, &mut core, &topic, &cfg_rw, path.clone()).unwrap_err();
        assert!(released.is_empty());
        assert_eq!(reg.active("plug").unwrap().thing_id(), id);
        assert!(reg.active("plug").unwrap().accepted().is_empty());
        assert!(core.mounted.contains_key(&path));
        assert_invariants(&reg);

        // 2. `unmount_owned` succeeds, `register_thing` fails -> Active becomes Unmounted.
        core.fail_next_register = true;
        let released = mount_one(&mut reg, &mut core, &topic, &cfg_rw, path.clone()).unwrap_err();
        assert_eq!(released, vec!["plug/state".to_string()]);
        assert!(reg.active("plug").is_none());
        assert!(reg.by_thing(&id).is_none());
        assert!(!core.mounted.contains_key(&path));
        assert!(matches!(reg.mounts[&path].view(), SlotView::Unmounted(_)));
        assert_invariants(&reg);

        // 3. Returning with the original (unchanged) config re-registers in core instead of
        //    skipping `register_thing` on an unmounted path.
        let (restored_id, _, _, _) =
            mount_one(&mut reg, &mut core, &topic, &cfg_ro, path.clone()).unwrap();
        assert_eq!(restored_id, id);
        assert!(core.mounted.contains_key(&path));
        assert_invariants(&reg);
    }

    #[test]
    fn replace_retired_and_unmounted_partial_failures_track_rotated_identity() {
        let mut reg = RegistryState::default();
        let mut core = FakeCore::default();
        let path = Path::new("/adapters/mqtt/switch/plug").unwrap();
        let (topic, cfg_a) = parse_cfg(
            "homeassistant/switch/plug/config",
            json!({ "unique_id": "plug_a", "state_topic": "plug/a" }),
        );
        let (_, cfg_b) = parse_cfg(
            "homeassistant/switch/plug/config",
            json!({
                "unique_id": "plug_b",
                "state_topic": "plug/b",
                "command_topic": "plug/b/set",
            }),
        );
        let (id_a, _, _, _) = mount_one(&mut reg, &mut core, &topic, &cfg_a, path.clone()).unwrap();
        assert!(reg
            .retire_with(&mut core, &topic.topic_key(), 16, false)
            .is_some());

        // 1. Atomic `replace_hardware` fails -> slot stays Retired with id_a and prior schemas.
        core.fail_next_replace = true;
        assert!(mount_one(&mut reg, &mut core, &topic, &cfg_b, path.clone()).is_err());
        assert_eq!(core.mounted[&path].0, id_a);
        assert!(matches!(reg.mounts[&path].view(), SlotView::Retired(_)));
        assert_invariants(&reg);

        // 2a. Atomic eviction failure on `Retired` leaves the mount, identity, and slot untouched.
        core.fail_next_evict = true;
        assert!(!reg.evict_tombstone(&mut core, &path));
        assert_eq!(core.mounted[&path].0, id_a);
        assert_eq!(core.known[&path], id_a);
        assert!(matches!(reg.mounts[&path].view(), SlotView::Retired(_)));
        assert_invariants(&reg);

        // 2b. Atomic eviction failure on `Rotated` and `Unmounted` likewise retains each slot.
        let rotated_2 = core.replace_hardware(&path, None).unwrap();
        assert_ne!(rotated_2, id_a);
        reg.apply_slot_event(&path, SlotEvent::HardwareReplaced { new_id: rotated_2 })
            .unwrap();
        core.fail_next_evict = true;
        assert!(!reg.evict_tombstone(&mut core, &path));
        assert_eq!(core.mounted[&path].0, rotated_2);
        match reg.mounts[&path].view() {
            SlotView::Rotated(r) => assert_eq!(r.tombstone().thing_id(), rotated_2),
            SlotView::Active(_) | SlotView::Retired(_) | SlotView::Unmounted(_) => {
                panic!("expected Rotated")
            }
        }
        assert_invariants(&reg);

        core.unmount_owned(&path).unwrap();
        reg.apply_slot_event(&path, SlotEvent::UnmountedOnRefreshFailure)
            .unwrap();
        core.fail_next_evict = true;
        assert!(!reg.evict_tombstone(&mut core, &path));
        assert_eq!(core.known[&path], rotated_2);
        assert!(!core.mounted.contains_key(&path));
        match reg.mounts[&path].view() {
            SlotView::Unmounted(t) => assert_eq!(t.thing_id(), rotated_2),
            SlotView::Active(_) | SlotView::Retired(_) | SlotView::Rotated(_) => {
                panic!("expected Unmounted")
            }
        }
        assert_invariants(&reg);

        // 3a. `ReplaceUnmounted`: transient empty `register_thing` succeeds, `replace_hardware`
        //     fails, rollback `unmount_owned` succeeds -> slot returns to Unmounted.
        core.fail_next_replace = true;
        assert!(mount_one(&mut reg, &mut core, &topic, &cfg_b, path.clone()).is_err());
        assert!(!core.mounted.contains_key(&path));
        match reg.mounts[&path].view() {
            SlotView::Unmounted(t) => assert_eq!(t.thing_id(), rotated_2),
            SlotView::Active(_) | SlotView::Retired(_) | SlotView::Rotated(_) => {
                panic!("expected Unmounted")
            }
        }
        assert_invariants(&reg);

        // 3b. `ReplaceUnmounted`: `replace_hardware` fails AND rollback `unmount_owned` fails ->
        //     slot stays Retired with empty schemas (never the incoming device's schemas).
        core.fail_next_replace = true;
        core.fail_next_unmount = true;
        assert!(mount_one(&mut reg, &mut core, &topic, &cfg_b, path.clone()).is_err());
        let (mounted_id, mounted_emitted, mounted_accepted) = &core.mounted[&path];
        assert_eq!(*mounted_id, rotated_2);
        assert!(mounted_emitted.is_empty());
        assert!(mounted_accepted.is_empty());
        match reg.mounts[&path].view() {
            SlotView::Retired(r) => {
                assert_eq!(r.tombstone().thing_id(), rotated_2);
                assert!(r.emitted().is_empty());
                assert!(r.accepted().is_empty());
            }
            SlotView::Active(_) | SlotView::Rotated(_) | SlotView::Unmounted(_) => {
                panic!("expected Retired")
            }
        }
        assert_invariants(&reg);

        // 4. Retry succeeds, mints a fresh identity distinct from `rotated_2`, and installs
        //    `cfg_b`'s schemas.
        let (id_b, _, _, _) = mount_one(&mut reg, &mut core, &topic, &cfg_b, path.clone()).unwrap();
        assert_ne!(id_b, rotated_2);
        let (expected_emitted, expected_accepted) = schemas::schemas_for_config(&cfg_b, true);
        assert_eq!(core.mounted[&path].1, expected_emitted);
        assert_eq!(core.mounted[&path].2, expected_accepted);
        assert_invariants(&reg);
    }

    #[test]
    fn tombstone_eviction_rotates_core_identity_and_fails_closed_on_error() {
        let path_a = Path::new("/adapters/mqtt/room/a").unwrap();
        let path_b = Path::new("/adapters/mqtt/room/b").unwrap();
        let (topic_a, cfg_a) = parse_cfg(
            "homeassistant/lock/room/a/config",
            json!({
                "unique_id": "dev_a",
                "state_topic": "room/a/state",
                "command_topic": "room/a/set",
            }),
        );
        let (topic_b, cfg_b) = parse_cfg(
            "homeassistant/switch/room/b/config",
            json!({ "unique_id": "dev_b", "state_topic": "room/b/state" }),
        );
        let (topic_c, cfg_c) = parse_cfg(
            "homeassistant/switch/room/a/config",
            json!({ "unique_id": "dev_c", "state_topic": "room/c/state" }),
        );
        let lock_schema = SchemaName::parse("lock@1").unwrap();

        // 1. Retired tombstone evicted at max_retired_paths = 1 cannot leak ThingId,
        //    schemas, or a stale mount timestamp to C.
        {
            let mut reg = RegistryState::default();
            let mut core = FakeCore::default();
            let (id_a, _, _, _) =
                mount_one(&mut reg, &mut core, &topic_a, &cfg_a, path_a.clone()).unwrap();
            let _ = mount_one(&mut reg, &mut core, &topic_b, &cfg_b, path_b.clone()).unwrap();

            assert!(reg
                .retire_with(&mut core, &topic_a.topic_key(), 1, true)
                .is_some());
            assert!(reg.mounts.contains_key(&path_a));

            assert!(reg
                .retire_with(&mut core, &topic_b.topic_key(), 1, false)
                .is_some());
            assert!(!reg.mounts.contains_key(&path_a));
            assert!(!core.mounted.contains_key(&path_a));
            assert!(!core.known.contains_key(&path_a));
            assert_invariants(&reg);

            // Simulate a path-glob grant created after eviction while path_a is vacant.
            core.clock += 10;
            let grant_created_at = core.clock;

            let plan = reg
                .prepare(topic_c.topic_key(), path_a.clone(), &cfg_c, 16)
                .unwrap();
            let (id_c, final_path, _, _) = reg
                .mount_with(&mut core, &plan, BTreeSet::new(), true, 1)
                .unwrap();
            assert_eq!(final_path, path_a);
            assert_ne!(id_c, id_a);
            assert!(core.mounted_since[&path_a] > grant_created_at);
            assert!(!core.mounted[&path_a].1.contains(&lock_schema));
            assert!(!core.mounted[&path_a].2.contains(&lock_schema));
            assert_invariants(&reg);
        }

        // 2. Unmounted tombstone eviction also rotates core identity without attaching schemas.
        {
            let mut reg = RegistryState::default();
            let mut core = FakeCore::default();
            let (sw_topic, sw_ro) = parse_cfg(
                "homeassistant/switch/room/a/config",
                json!({ "unique_id": "sw_a", "state_topic": "room/a/state" }),
            );
            let (_, sw_rw) = parse_cfg(
                "homeassistant/switch/room/a/config",
                json!({
                    "unique_id": "sw_a",
                    "state_topic": "room/a/state",
                    "command_topic": "room/a/set",
                }),
            );
            let (id_a, _, _, _) =
                mount_one(&mut reg, &mut core, &sw_topic, &sw_ro, path_a.clone()).unwrap();
            core.fail_next_register = true;
            assert!(mount_one(&mut reg, &mut core, &sw_topic, &sw_rw, path_a.clone()).is_err());
            assert!(matches!(reg.mounts[&path_a].view(), SlotView::Unmounted(_)));

            let _ = mount_one(&mut reg, &mut core, &topic_b, &cfg_b, path_b.clone()).unwrap();
            core.schema_log.clear();
            assert!(reg
                .retire_with(&mut core, &topic_b.topic_key(), 1, false)
                .is_some());
            assert!(!reg.mounts.contains_key(&path_a));
            assert!(!core.mounted.contains_key(&path_a));
            assert!(!core.known.contains_key(&path_a));
            assert!(core
                .schema_log
                .iter()
                .filter(|(id, _, _)| *id == id_a)
                .all(|(_, e, a)| e.is_empty() && a.is_empty()));
            assert_invariants(&reg);

            let (id_c, _, _, _) =
                mount_one(&mut reg, &mut core, &topic_c, &cfg_c, path_a.clone()).unwrap();
            assert_ne!(id_c, id_a);
            assert_invariants(&reg);
        }

        // 3. Failed rotation or unmount during eviction fails closed and retains the tombstone.
        {
            let mut reg = RegistryState::default();
            let mut core = FakeCore::default();
            let (id_a, _, _, _) =
                mount_one(&mut reg, &mut core, &topic_a, &cfg_a, path_a.clone()).unwrap();
            let _ = mount_one(&mut reg, &mut core, &topic_b, &cfg_b, path_b).unwrap();
            assert!(reg
                .retire_with(&mut core, &topic_a.topic_key(), 1, true)
                .is_some());

            core.fail_next_evict = true;
            assert!(reg
                .retire_with(&mut core, &topic_b.topic_key(), 1, false)
                .is_some());
            assert!(matches!(reg.mounts[&path_a].view(), SlotView::Retired(_)));
            assert_eq!(core.known[&path_a], id_a);
            assert_invariants(&reg);

            // C cannot silently inherit id_a when rotation still fails.
            core.fail_next_replace = true;
            assert!(mount_one(&mut reg, &mut core, &topic_c, &cfg_c, path_a.clone()).is_err());
            assert_eq!(core.mounted[&path_a].0, id_a);

            // Once rotation succeeds, C gets a distinct identity.
            let (id_c, _, _, _) =
                mount_one(&mut reg, &mut core, &topic_c, &cfg_c, path_a).unwrap();
            assert_ne!(id_c, id_a);
            assert_invariants(&reg);
        }
    }

    #[test]
    fn failed_cross_criticality_replacement_preserves_original_schemas_and_recovery() {
        let path = Path::new("/adapters/mqtt/door/unit").unwrap();
        let (sw_topic, sw_ro) = parse_cfg(
            "homeassistant/switch/door/unit/config",
            json!({ "unique_id": "sw_1", "state_topic": "door/sw/state" }),
        );
        let (_, sw_rw) = parse_cfg(
            "homeassistant/switch/door/unit/config",
            json!({
                "unique_id": "sw_1",
                "state_topic": "door/sw/state",
                "command_topic": "door/sw/set",
            }),
        );
        let (lock_topic, lock_cfg) = parse_cfg(
            "homeassistant/lock/door/unit/config",
            json!({
                "unique_id": "lock_2",
                "state_topic": "door/lock/state",
                "command_topic": "door/lock/set",
            }),
        );
        let (sw_emitted, sw_accepted) = schemas::schemas_for_config(&sw_ro, true);

        for fail_rollback_unmount in [false, true] {
            let mut reg = RegistryState::default();
            let mut core = FakeCore::default();
            let (id_sw, _, _, _) =
                mount_one(&mut reg, &mut core, &sw_topic, &sw_ro, path.clone()).unwrap();

            // Move the switch to Unmounted via a failed schema refresh.
            core.fail_next_register = true;
            assert!(mount_one(&mut reg, &mut core, &sw_topic, &sw_rw, path.clone()).is_err());
            assert!(matches!(reg.mounts[&path].view(), SlotView::Unmounted(_)));

            // Attempt to replace the unmounted switch with a critical lock, failing rotation.
            core.schema_log.clear();
            core.fail_next_replace = true;
            core.fail_next_unmount = fail_rollback_unmount;
            assert!(mount_one(&mut reg, &mut core, &lock_topic, &lock_cfg, path.clone()).is_err());

            // No critical/incoming schemas were ever registered under the switch's ThingId.
            for (id, emitted, accepted) in &core.schema_log {
                if *id == id_sw {
                    assert!(emitted.is_empty());
                    assert!(accepted.is_empty());
                }
            }
            if fail_rollback_unmount {
                let (mounted_id, emitted, accepted) = &core.mounted[&path];
                assert_eq!(*mounted_id, id_sw);
                assert!(emitted.is_empty());
                assert!(accepted.is_empty());
                match reg.mounts[&path].view() {
                    SlotView::Retired(r) => assert!(!r.tombstone().is_critical()),
                    SlotView::Active(_) | SlotView::Rotated(_) | SlotView::Unmounted(_) => {
                        panic!("expected Retired")
                    }
                }
            } else {
                assert!(!core.mounted.contains_key(&path));
                match reg.mounts[&path].view() {
                    SlotView::Unmounted(t) => assert!(!t.is_critical()),
                    SlotView::Active(_) | SlotView::Retired(_) | SlotView::Rotated(_) => {
                        panic!("expected Unmounted")
                    }
                }
            }
            assert_invariants(&reg);

            // Original non-critical switch recovers cleanly with its original ThingId & schemas.
            let (restored_id, _, _, _) =
                mount_one(&mut reg, &mut core, &sw_topic, &sw_ro, path.clone()).unwrap();
            assert_eq!(restored_id, id_sw);
            assert!(!reg.active("sw_1").unwrap().is_critical());
            assert_eq!(core.mounted[&path].1, sw_emitted);
            assert_eq!(core.mounted[&path].2, sw_accepted);
            assert!(!core.mounted[&path]
                .1
                .iter()
                .chain(core.mounted[&path].2.iter())
                .any(policy::is_critical_schema));
            assert_invariants(&reg);
        }
    }

    #[test]
    fn strip_critical_refresh_failures_do_not_corrupt_schemas_or_leave_unmounted_active() {
        let (sw_topic, sw_cfg) = parse_cfg(
            "homeassistant/switch/alias/config",
            json!({
                "unique_id": "sw_alias",
                "state_topic": "alias/state",
                "command_topic": "door/set",
            }),
        );
        let (lock_topic, lock_cfg) = parse_cfg(
            "homeassistant/lock/front/config",
            json!({
                "unique_id": "front_lock",
                "state_topic": "door/state",
                "command_topic": "door/set",
            }),
        );
        let sw_path = Path::new("/adapters/mqtt/switch/alias").unwrap();
        let lock_path = Path::new("/adapters/mqtt/lock/front").unwrap();

        // Case 1: `unmount_owned` fails -> switch stays Active, command_topic stripped,
        // registered `accepted` schemas NOT falsely mutated.
        {
            let mut reg = RegistryState::default();
            let mut core = FakeCore::default();
            mount_one(&mut reg, &mut core, &sw_topic, &sw_cfg, sw_path.clone()).unwrap();
            let orig_accepted = reg.active("sw_alias").unwrap().accepted().to_vec();
            assert!(!orig_accepted.is_empty());

            core.fail_next_unmount = true;
            let (_, _, unused, _) =
                mount_one(&mut reg, &mut core, &lock_topic, &lock_cfg, lock_path.clone()).unwrap();
            assert!(unused.is_empty());
            let sw = reg.active("sw_alias").unwrap();
            assert!(sw.config().command_topic.is_none());
            assert_eq!(sw.accepted(), orig_accepted.as_slice());
            assert_invariants(&reg);
        }

        // Case 2: `unmount_owned` succeeds, `register_thing` fails -> switch becomes
        // Unmounted (removed from all active indices) and its topic is returned for unsub.
        {
            let mut reg = RegistryState::default();
            let mut core = FakeCore::default();
            let (sw_id, _, _, _) =
                mount_one(&mut reg, &mut core, &sw_topic, &sw_cfg, sw_path.clone()).unwrap();
            // Mount lock first via direct call to `strip_critical_topics_from_non_critical`
            // so `fail_next_register` hits the switch's refresh, not the lock's register.
            core.fail_next_register = true;
            let released =
                reg.strip_critical_topics_from_non_critical(&mut core, &lock_cfg, true, 16);
            assert_eq!(released, vec!["alias/state".to_string()]);
            assert!(reg.active("sw_alias").is_none());
            assert!(reg.by_thing(&sw_id).is_none());
            assert!(!core.mounted.contains_key(&sw_path));
            assert!(matches!(reg.mounts[&sw_path].view(), SlotView::Unmounted(_)));
            assert_invariants(&reg);
        }
    }

    #[test]
    fn eviction_forgets_identity_across_restart_and_protects_follow_new_false_grant() {
        use wrath_core::{
            monotonic_utc_now, AskReason, GrantCheck, GrantDecision, GrantTable, Provenance,
            SafetyClass,
        };

        let path_a = Path::new("/adapters/mqtt/room/a").unwrap();
        let path_b = Path::new("/adapters/mqtt/room/b").unwrap();
        let (topic_a, cfg_a) = parse_cfg(
            "homeassistant/switch/room/a/config",
            json!({ "unique_id": "dev_a", "state_topic": "room/a/state" }),
        );
        let (topic_b, cfg_b) = parse_cfg(
            "homeassistant/switch/room/b/config",
            json!({ "unique_id": "dev_b", "state_topic": "room/b/state" }),
        );
        let (topic_c, cfg_c) = parse_cfg(
            "homeassistant/switch/room/a/config",
            json!({ "unique_id": "dev_c", "state_topic": "room/c/state" }),
        );

        let mut core_before = RealCore::new();
        let mut reg_before = RegistryState::default();
        let (id_a, _, _, _) =
            mount_one(&mut reg_before, &mut core_before, &topic_a, &cfg_a, path_a.clone())
                .unwrap();
        let _ = mount_one(&mut reg_before, &mut core_before, &topic_b, &cfg_b, path_b.clone())
            .unwrap();

        assert!(reg_before
            .retire_with(&mut core_before, &topic_a.topic_key(), 1, false)
            .is_some());
        assert!(reg_before
            .retire_with(&mut core_before, &topic_b.topic_key(), 1, false)
            .is_some());

        // Eviction removes path_a from both live core state and the durable identity journal.
        assert!(core_before.tree.resolve(&path_a).is_none());
        assert!(core_before.tree.known(&path_a).is_none());
        assert!(core_before
            .journal
            .stored()
            .iter()
            .all(|(p, _)| p != &path_a));
        assert!(core_before.tree.known(&path_b).is_some());

        // Create a `follow_new = false` grant while path_a is vacant.
        let grants = GrantTable::new();
        grants.set_policy_active(true);
        let reader = PrincipalId::new("/principals/reader").unwrap();
        grants.register_principal(
            reader.clone(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        );
        let grant = Grant::new(
            reader.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        )
        .with_follow_new(false);
        let grant_created_at = grant.created_at;
        grants.add_grant(grant).unwrap();

        // Simulate a full restart: fresh PathTree restored from the journal + fresh RegistryState.
        let journal = Arc::clone(&core_before.journal);
        drop(reg_before);
        drop(core_before);
        let mut core_after = RealCore::with_journal(journal);
        let mut reg_after = RegistryState::default();

        let (id_c, final_path, _, _) =
            mount_one(&mut reg_after, &mut core_after, &topic_c, &cfg_c, path_a.clone()).unwrap();
        assert_eq!(final_path, path_a);
        assert_ne!(id_c, id_a);
        let mounted_at = core_after.tree.mounted_at(id_c, &path_a).unwrap();
        assert!(mounted_at > grant_created_at);

        let schema = SchemaName::parse("switch@1").unwrap();
        let decision = grants.evaluate(&GrantCheck {
            principal: &reader,
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Receive,
            thing_id: id_c,
            path: &path_a,
            schema: &schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: Some(mounted_at),
            provenance: Provenance::from_origin(Origin::Human),
            hop_count: 0,
            now: monotonic_utc_now(),
        });
        assert!(
            matches!(
                decision,
                GrantDecision::Ask {
                    reason: AskReason::NewThingOnProtectedGrant,
                    ..
                }
            ),
            "expected NewThingOnProtectedGrant after restart, got {decision:?}"
        );
        assert_invariants(&reg_after);
    }

    #[test]
    fn eviction_fails_closed_on_journal_delete_error_until_durable_retry() {
        use std::sync::atomic::Ordering;
        use wrath_core::{
            monotonic_utc_now, AskReason, GrantCheck, GrantDecision, GrantTable, Provenance,
            SafetyClass,
        };

        let path_a = Path::new("/adapters/mqtt/room/a").unwrap();
        let path_b = Path::new("/adapters/mqtt/room/b").unwrap();
        let (topic_a, cfg_a) = parse_cfg(
            "homeassistant/switch/room/a/config",
            json!({ "unique_id": "dev_a", "state_topic": "room/a/state" }),
        );
        let (topic_b, cfg_b) = parse_cfg(
            "homeassistant/switch/room/b/config",
            json!({ "unique_id": "dev_b", "state_topic": "room/b/state" }),
        );
        let (topic_c, cfg_c) = parse_cfg(
            "homeassistant/switch/room/a/config",
            json!({ "unique_id": "dev_c", "state_topic": "room/c/state" }),
        );

        let mut core_before = RealCore::new();
        let mut reg_before = RegistryState::default();
        let (id_a, _, _, _) =
            mount_one(&mut reg_before, &mut core_before, &topic_a, &cfg_a, path_a.clone())
                .unwrap();
        let _ = mount_one(&mut reg_before, &mut core_before, &topic_b, &cfg_b, path_b).unwrap();

        assert!(reg_before
            .retire_with(&mut core_before, &topic_a.topic_key(), 1, false)
            .is_some());

        // A failed durable deletion must fail eviction closed and preserve the mount,
        // remembered identity, and local tombstone for retry.
        core_before.journal.fail_deletes.store(true, Ordering::SeqCst);
        assert!(reg_before
            .retire_with(&mut core_before, &topic_b.topic_key(), 1, false)
            .is_some());
        assert!(matches!(
            reg_before.mounts[&path_a].view(),
            SlotView::Retired(_)
        ));
        assert_eq!(core_before.tree.resolve(&path_a), Some(id_a));
        assert_eq!(
            core_before.tree.known(&path_a).map(|k| k.thing_id),
            Some(id_a)
        );
        assert_invariants(&reg_before);

        // Retrying while persistence still fails must keep failing rather than returning Ok on
        // a prematurely cleared in-memory entry.
        assert!(!reg_before.evict_tombstone(&mut core_before, &path_a));
        assert_eq!(
            core_before.tree.known(&path_a).map(|k| k.thing_id),
            Some(id_a)
        );

        // Reconstructing from the journal after the failed write matches the preserved live state.
        let reconstructed_failed = RealCore::with_journal(Arc::clone(&core_before.journal));
        assert_eq!(
            reconstructed_failed.tree.known(&path_a).map(|k| k.thing_id),
            Some(id_a)
        );
        drop(reconstructed_failed);

        // Once persistence recovers, retrying eviction durably deletes the identity and drops
        // the tombstone.
        core_before
            .journal
            .fail_deletes
            .store(false, Ordering::SeqCst);
        assert!(reg_before.evict_tombstone(&mut core_before, &path_a));
        assert!(!reg_before.mounts.contains_key(&path_a));
        assert!(core_before.tree.resolve(&path_a).is_none());
        assert!(core_before.tree.known(&path_a).is_none());
        assert!(core_before
            .journal
            .stored()
            .iter()
            .all(|(p, _)| p != &path_a));
        assert_invariants(&reg_before);

        let grants = GrantTable::new();
        grants.set_policy_active(true);
        let reader = PrincipalId::new("/principals/reader").unwrap();
        grants.register_principal(
            reader.clone(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        );
        let grant = Grant::new(
            reader.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        )
        .with_follow_new(false);
        let grant_created_at = grant.created_at;
        grants.add_grant(grant).unwrap();

        let journal = Arc::clone(&core_before.journal);
        drop(reg_before);
        drop(core_before);
        let mut core_after = RealCore::with_journal(journal);
        let mut reg_after = RegistryState::default();
        let (id_c, _, _, _) =
            mount_one(&mut reg_after, &mut core_after, &topic_c, &cfg_c, path_a.clone()).unwrap();
        assert_ne!(id_c, id_a);
        let mounted_at = core_after.tree.mounted_at(id_c, &path_a).unwrap();
        assert!(mounted_at > grant_created_at);

        let schema = SchemaName::parse("switch@1").unwrap();
        let decision = grants.evaluate(&GrantCheck {
            principal: &reader,
            subscriber_class: SubscriberClass::Standard,
            action: BusAction::Receive,
            thing_id: id_c,
            path: &path_a,
            schema: &schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: Some(mounted_at),
            provenance: Provenance::from_origin(Origin::Human),
            hop_count: 0,
            now: monotonic_utc_now(),
        });
        assert!(
            matches!(
                decision,
                GrantDecision::Ask {
                    reason: AskReason::NewThingOnProtectedGrant,
                    ..
                }
            ),
            "expected NewThingOnProtectedGrant after durable retry and restart, got {decision:?}"
        );
        assert_invariants(&reg_after);
    }

    #[test]
    fn eviction_does_not_rotate_unrelated_returning_device() {
        use wrath_core::{
            monotonic_utc_now, GrantCheck, GrantDecision, GrantTable, Provenance, SafetyClass,
        };

        let path_a = Path::new("/adapters/mqtt/room/a").unwrap();
        let path_b = Path::new("/adapters/mqtt/room/b").unwrap();
        let path_d = Path::new("/adapters/mqtt/room/d").unwrap();
        let path_e = Path::new("/adapters/mqtt/room/e").unwrap();
        let (topic_a, cfg_a) = parse_cfg(
            "homeassistant/switch/room/a/config",
            json!({ "unique_id": "dev_a", "state_topic": "room/a/state" }),
        );
        let (topic_b, cfg_b) = parse_cfg(
            "homeassistant/switch/room/b/config",
            json!({ "unique_id": "dev_b", "state_topic": "room/b/state" }),
        );
        let (topic_d, cfg_d) = parse_cfg(
            "homeassistant/switch/room/d/config",
            json!({ "unique_id": "dev_d", "state_topic": "room/d/state" }),
        );
        let (topic_e, cfg_e) = parse_cfg(
            "homeassistant/switch/room/e/config",
            json!({ "unique_id": "dev_e", "state_topic": "room/e/state" }),
        );

        let mut core_before = RealCore::new();
        let mut reg_before = RegistryState::default();
        let (id_d, _, _, _) =
            mount_one(&mut reg_before, &mut core_before, &topic_d, &cfg_d, path_d.clone())
                .unwrap();
        let (id_e, _, _, _) =
            mount_one(&mut reg_before, &mut core_before, &topic_e, &cfg_e, path_e.clone())
                .unwrap();
        let since_d = core_before.tree.mounted_at(id_d, &path_d).unwrap();
        let since_e = core_before.tree.mounted_at(id_e, &path_e).unwrap();
        let (d_emitted, d_accepted) = schemas::schemas_for_config(&cfg_d, true);

        let grants = GrantTable::new();
        grants.set_policy_active(true);
        let reader = PrincipalId::new("/principals/reader").unwrap();
        grants.register_principal(
            reader.clone(),
            PrincipalKind::Human,
            SubscriberClass::Standard,
        );
        grants
            .add_grant(Grant::new(
                reader.clone(),
                BusAction::Receive,
                GrantTarget::Thing(id_d),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
        grants
            .add_grant(
                Grant::new(
                    reader.clone(),
                    BusAction::Receive,
                    GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/room/e").unwrap()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                )
                .with_follow_new(false),
            )
            .unwrap();

        // Restart: restore D as an unclaimed mount (restore.rs:79-85) and E only as a remembered
        // identity (restore.rs:47-52).
        let journal = Arc::clone(&core_before.journal);
        let mut core_after = RealCore::with_journal(journal);
        core_after
            .tree
            .restore_owned_unclaimed(
                path_d.clone(),
                d_emitted,
                d_accepted,
                core_after.owner.clone(),
                Vec::new(),
            )
            .unwrap();
        let mut reg_after = RegistryState::default();

        // Evict unrelated A before D and E are rediscovered.
        let _ = mount_one(&mut reg_after, &mut core_after, &topic_a, &cfg_a, path_a.clone())
            .unwrap();
        let _ = mount_one(&mut reg_after, &mut core_after, &topic_b, &cfg_b, path_b).unwrap();
        assert!(reg_after
            .retire_with(&mut core_after, &topic_a.topic_key(), 1, false)
            .is_some());
        assert!(reg_after
            .retire_with(&mut core_after, &topic_b.topic_key(), 1, false)
            .is_some());
        assert!(core_after.tree.known(&path_a).is_none());

        // Late-returning D and E keep their saved ThingIds, mount timestamps, and grants.
        let (id_d_back, _, _, _) =
            mount_one(&mut reg_after, &mut core_after, &topic_d, &cfg_d, path_d.clone()).unwrap();
        let (id_e_back, _, _, _) =
            mount_one(&mut reg_after, &mut core_after, &topic_e, &cfg_e, path_e.clone()).unwrap();
        assert_eq!(id_d_back, id_d);
        assert_eq!(id_e_back, id_e);
        assert_eq!(core_after.tree.mounted_at(id_d_back, &path_d), Some(since_d));
        assert_eq!(core_after.tree.mounted_at(id_e_back, &path_e), Some(since_e));

        let schema = SchemaName::parse("switch@1").unwrap();
        for (id, path, mounted_at) in [(id_d_back, &path_d, since_d), (id_e_back, &path_e, since_e)]
        {
            let decision = grants.evaluate(&GrantCheck {
                principal: &reader,
                subscriber_class: SubscriberClass::Standard,
                action: BusAction::Receive,
                thing_id: id,
                path,
                schema: &schema,
                schema_ephemeral: false,
                schema_safety: SafetyClass::Standard,
                thing_mounted_at: Some(mounted_at),
                provenance: Provenance::from_origin(Origin::Human),
                hop_count: 0,
                now: monotonic_utc_now(),
            });
            assert!(
                matches!(decision, GrantDecision::Allow { .. }),
                "expected Allow for returning device at {path}, got {decision:?}"
            );
        }
        assert_invariants(&reg_after);
    }

    #[test]
    fn aliased_replacement_with_changed_schemas_keeps_alias_and_registry_in_sync() {
        let path = Path::new("/adapters/mqtt/door/unit").unwrap();
        let alias = Path::new("/home/entry/unit").unwrap();
        let (lock_topic, lock_cfg) = parse_cfg(
            "homeassistant/lock/door/unit/config",
            json!({
                "unique_id": "lock_a",
                "state_topic": "door/a/state",
                "command_topic": "door/a/set",
            }),
        );
        let (sw_topic, sw_ro) = parse_cfg(
            "homeassistant/switch/door/unit/config",
            json!({ "unique_id": "sw_b", "state_topic": "door/b/state" }),
        );
        let (_, sw_rw) = parse_cfg(
            "homeassistant/switch/door/unit/config",
            json!({
                "unique_id": "sw_b",
                "state_topic": "door/b/state",
                "command_topic": "door/b/set",
            }),
        );

        let mut core = RealCore::new();
        let mut reg = RegistryState::default();
        let (id_a, _, _, _) =
            mount_one(&mut reg, &mut core, &lock_topic, &lock_cfg, path.clone()).unwrap();
        core.tree.mount_alias(id_a, alias.clone()).unwrap();

        // Retire A and replace with B whose schemas differ (dropping lock@1).
        assert!(reg
            .retire_with(&mut core, &lock_topic.topic_key(), 16, true)
            .is_some());
        let (id_b, final_path, _, _) =
            mount_one(&mut reg, &mut core, &sw_topic, &sw_ro, path.clone()).unwrap();
        assert_eq!(final_path, path);
        assert_ne!(id_b, id_a);
        assert_eq!(id_b.generation, id_a.generation + 1);
        assert_eq!(core.tree.resolve(&path), Some(id_b));
        assert_eq!(core.tree.resolve(&alias), Some(id_b));
        assert!(core.tree.paths_for(id_a).is_empty());
        assert_eq!(core.tree.list().len(), 1);
        let (expected_emitted, expected_accepted) = schemas::schemas_for_config(&sw_ro, true);
        let record_b = core.tree.get(id_b).unwrap();
        assert_eq!(record_b.primary_path, path);
        assert_eq!(record_b.aliases, vec![alias.clone()]);
        assert_eq!(record_b.schemas_emitted, expected_emitted);
        assert_eq!(record_b.schemas_accepted, expected_accepted);
        let lock_schema = SchemaName::parse("lock@1").unwrap();
        assert!(!record_b.schemas_emitted.contains(&lock_schema));
        assert!(!record_b.schemas_accepted.contains(&lock_schema));
        assert_eq!(reg.active("sw_b").unwrap().thing_id(), id_b);
        assert!(reg.by_thing(&id_b).is_some());
        assert_invariants(&reg);

        // Also cover restoring the same unique_id with changed schemas onto a `Rotated` slot
        // while the alias is still live.
        assert!(reg
            .retire_with(&mut core, &sw_topic.topic_key(), 16, false)
            .is_some());
        let rotated = core.replace_hardware(&path, None).unwrap();
        reg.apply_slot_event(&path, SlotEvent::HardwareReplaced { new_id: rotated })
            .unwrap();
        assert!(matches!(reg.mounts[&path].view(), SlotView::Rotated(_)));

        let (id_b2, _, _, _) =
            mount_one(&mut reg, &mut core, &sw_topic, &sw_rw, path.clone()).unwrap();
        assert_ne!(id_b2, id_b);
        assert_eq!(core.tree.resolve(&path), Some(id_b2));
        assert_eq!(core.tree.resolve(&alias), Some(id_b2));
        assert_eq!(core.tree.list().len(), 1);
        let (rw_emitted, rw_accepted) = schemas::schemas_for_config(&sw_rw, true);
        let record_b2 = core.tree.get(id_b2).unwrap();
        assert_eq!(record_b2.schemas_emitted, rw_emitted);
        assert_eq!(record_b2.schemas_accepted, rw_accepted);
        assert_eq!(reg.active("sw_b").unwrap().thing_id(), id_b2);
        assert_invariants(&reg);
    }
}
