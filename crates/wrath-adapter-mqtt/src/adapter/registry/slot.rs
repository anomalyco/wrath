//! Pure, sealed state machine for a single MQTT discovery path slot.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use wrath_adapter_sdk::wrath_core::{Path, SchemaName, ThingId};

use crate::codec;
use crate::discovery::DiscoveryConfig;
use crate::policy;

#[derive(Default)]
enum AvailabilityState {
    #[default]
    Unknown,
    Known {
        per_topic: BTreeMap<String, bool>,
        aggregate: bool,
    },
}

/// An actively mounted MQTT-discovered entity.
///
/// All fields are private so identity, path, and registered schemas can only
/// change through [`step`].
pub(in crate::adapter) struct ActiveBinding {
    topic_key: String,
    thing_id: ThingId,
    path: Path,
    config: DiscoveryConfig,
    /// Command topics declared before policy filtering so grouped downgrade checks still detect
    /// overlap when outbound command topics are stripped by policy.
    raw_command_topics: BTreeSet<String>,
    emitted: Vec<SchemaName>,
    /// The schemas this entity takes requests on.
    accepted: Vec<SchemaName>,
    /// Last known component state fields for multi-topic components (light, cover, climate, fan).
    cached_state: Map<String, Value>,
    availability: AvailabilityState,
}

impl ActiveBinding {
    pub(in crate::adapter) fn topic_key(&self) -> &str {
        &self.topic_key
    }

    pub(in crate::adapter) fn thing_id(&self) -> ThingId {
        self.thing_id
    }

    pub(in crate::adapter) fn path(&self) -> &Path {
        &self.path
    }

    pub(in crate::adapter) fn config(&self) -> &DiscoveryConfig {
        &self.config
    }

    pub(super) fn emitted(&self) -> &[SchemaName] {
        &self.emitted
    }

    pub(in crate::adapter) fn accepted(&self) -> &[SchemaName] {
        &self.accepted
    }

    pub(in crate::adapter) fn cached_state(&self) -> &Map<String, Value> {
        &self.cached_state
    }

    pub(in crate::adapter) fn is_critical(&self) -> bool {
        policy::is_critical_binding(&self.config, &self.emitted, &self.accepted)
    }

    pub(in crate::adapter) fn all_command_topics(&self) -> BTreeSet<String> {
        let mut topics = self.raw_command_topics.clone();
        topics.extend(policy::command_topics(&self.config));
        topics
    }

    pub(in crate::adapter) fn available(&self) -> Option<bool> {
        match self.availability {
            AvailabilityState::Unknown => None,
            AvailabilityState::Known { aggregate, .. } => Some(aggregate),
        }
    }

    pub(super) fn observe_availability(&mut self, topic: &str, raw: &str) -> Option<bool> {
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

    pub(super) fn config_and_cache_mut(&mut self) -> (&DiscoveryConfig, &mut Map<String, Value>) {
        (&self.config, &mut self.cached_state)
    }

    /// Removes outbound command topics now owned by a critical entity.
    /// Does not alter identity, path, or the schemas currently registered in the hub.
    pub(super) fn strip_command_topics(&mut self, owned: &BTreeSet<String>) -> Vec<(String, String)> {
        policy::retain_command_topics(&mut self.config, |_, t| !owned.contains(t))
    }
}

/// Inputs required to install an [`ActiveBinding`] via [`SlotEvent::CommitMount`].
pub(super) struct NewBinding {
    pub(super) topic_key: String,
    pub(super) thing_id: ThingId,
    pub(super) path: Path,
    pub(super) config: DiscoveryConfig,
    pub(super) raw_command_topics: BTreeSet<String>,
    pub(super) emitted: Vec<SchemaName>,
    pub(super) accepted: Vec<SchemaName>,
}

impl NewBinding {
    fn into_active(self) -> ActiveBinding {
        ActiveBinding {
            topic_key: self.topic_key,
            thing_id: self.thing_id,
            path: self.path,
            config: self.config,
            raw_command_topics: self.raw_command_topics,
            emitted: self.emitted,
            accepted: self.accepted,
            cached_state: Map::new(),
            availability: AvailabilityState::Unknown,
        }
    }
}

/// Identity and criticality remembered for a path that is no longer active in MQTT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Tombstone {
    unique_id: String,
    topic_key: String,
    thing_id: ThingId,
    was_critical: bool,
}

impl Tombstone {
    fn from_active(binding: &ActiveBinding) -> Self {
        Self {
            unique_id: binding.config.unique_id.clone(),
            topic_key: binding.topic_key.clone(),
            thing_id: binding.thing_id,
            was_critical: binding.is_critical(),
        }
    }

    pub(super) fn unique_id(&self) -> &str {
        &self.unique_id
    }

    pub(super) fn topic_key(&self) -> &str {
        &self.topic_key
    }

    pub(super) fn thing_id(&self) -> ThingId {
        self.thing_id
    }

    pub(super) fn is_critical(&self) -> bool {
        self.was_critical
    }

    fn check_same_identity(&self, new: &NewBinding) -> Result<(), SlotError> {
        if self.topic_key != new.topic_key {
            return Err(SlotError::TombstoneTopicMismatch);
        }
        if self.was_critical && !new.config.component.is_critical() {
            return Err(SlotError::CriticalDowngrade);
        }
        Ok(())
    }
}

/// A retired path that remains mounted in the hub with its last registered schemas.
pub(super) struct RetiredMount {
    tombstone: Tombstone,
    emitted: Vec<SchemaName>,
    accepted: Vec<SchemaName>,
}

impl RetiredMount {
    fn from_active(binding: &ActiveBinding) -> Self {
        Self {
            tombstone: Tombstone::from_active(binding),
            emitted: binding.emitted.clone(),
            accepted: binding.accepted.clone(),
        }
    }

    pub(super) fn tombstone(&self) -> &Tombstone {
        &self.tombstone
    }

    pub(super) fn emitted(&self) -> &[SchemaName] {
        &self.emitted
    }

    pub(super) fn accepted(&self) -> &[SchemaName] {
        &self.accepted
    }
}

/// Sealed occupied entry stored in `RegistryState::mounts`.
/// Callers cannot construct or swap variants outside [`step`].
pub(super) struct MountSlot(Occupied);

enum Occupied {
    /// Actively mounted in the hub and indexed in all active lookup maps.
    Active(Box<ActiveBinding>),
    /// Retired from MQTT, still mounted in the hub with its original (unrotated) identity.
    /// Foreign `unique_id`s cannot commit here until `HardwareReplaced` moves it to `Rotated`.
    Retired(RetiredMount),
    /// Retired from MQTT and mounted in the hub under a freshly rotated `ThingId` minted by
    /// `replace_hardware`. Eligible for a foreign `CommitMount` (matching that `ThingId`) or
    /// `UnmountedOnRefreshFailure` once unmounted from the hub.
    Rotated(RetiredMount),
    /// Unmounted in the hub after `unmount_owned` succeeded (following a failed `register_thing`,
    /// a rolled-back transient remount, or while recording a completed `evict_owned`).
    /// The hub may still remember the path's identity, so the tombstone stays until
    /// restored, remounted and rotated for replacement, or forgotten via `EvictForgotten`.
    Unmounted(Tombstone),
}

/// Exhaustive read-only view of an occupied [`MountSlot`].
pub(super) enum SlotView<'a> {
    Active(&'a ActiveBinding),
    Retired(&'a RetiredMount),
    Rotated(&'a RetiredMount),
    Unmounted(&'a Tombstone),
}

impl MountSlot {
    pub(super) fn view(&self) -> SlotView<'_> {
        match &self.0 {
            Occupied::Active(binding) => SlotView::Active(binding),
            Occupied::Retired(retired) => SlotView::Retired(retired),
            Occupied::Rotated(rotated) => SlotView::Rotated(rotated),
            Occupied::Unmounted(tombstone) => SlotView::Unmounted(tombstone),
        }
    }

    pub(super) fn active(&self) -> Option<&ActiveBinding> {
        match &self.0 {
            Occupied::Active(binding) => Some(binding),
            Occupied::Retired(_) | Occupied::Rotated(_) | Occupied::Unmounted(_) => None,
        }
    }

    pub(super) fn active_mut(&mut self) -> Option<&mut ActiveBinding> {
        match &mut self.0 {
            Occupied::Active(binding) => Some(binding),
            Occupied::Retired(_) | Occupied::Rotated(_) | Occupied::Unmounted(_) => None,
        }
    }
}

enum SlotState {
    Vacant,
    Active(Box<ActiveBinding>),
    Retired(RetiredMount),
    Rotated(RetiredMount),
    Unmounted(Tombstone),
}

impl From<Option<MountSlot>> for SlotState {
    fn from(slot: Option<MountSlot>) -> Self {
        match slot {
            None => Self::Vacant,
            Some(MountSlot(Occupied::Active(binding))) => Self::Active(binding),
            Some(MountSlot(Occupied::Retired(retired))) => Self::Retired(retired),
            Some(MountSlot(Occupied::Rotated(rotated))) => Self::Rotated(rotated),
            Some(MountSlot(Occupied::Unmounted(tombstone))) => Self::Unmounted(tombstone),
        }
    }
}

impl From<SlotState> for Option<MountSlot> {
    fn from(state: SlotState) -> Self {
        match state {
            SlotState::Vacant => None,
            SlotState::Active(binding) => Some(MountSlot(Occupied::Active(binding))),
            SlotState::Retired(retired) => Some(MountSlot(Occupied::Retired(retired))),
            SlotState::Rotated(rotated) => Some(MountSlot(Occupied::Rotated(rotated))),
            SlotState::Unmounted(tombstone) => Some(MountSlot(Occupied::Unmounted(tombstone))),
        }
    }
}

/// Closed set of lifecycle events for a single path slot.
pub(super) enum SlotEvent {
    /// Install a newly registered, updated, restored, or replaced binding.
    CommitMount(Box<NewBinding>),
    /// In-place schema/identity refresh succeeded for an active binding.
    CommitRefresh {
        unique_id: String,
        thing_id: ThingId,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
    },
    /// `replace_hardware` succeeded on a retired mounted path, rotating its hub identity.
    HardwareReplaced { new_id: ThingId },
    /// `register_thing` succeeded with empty schemas on an unmounted tombstone solely to
    /// obtain a live mount prior to `replace_hardware`.
    RemountedBeforeReplace { thing_id: ThingId },
    /// `unmount_owned` succeeded and the path is no longer mounted in the hub (after a failed
    /// `register_thing`, after rolling back a transient remount, or during tombstone eviction).
    UnmountedOnRefreshFailure,
    /// Retire an active binding after an empty discovery config (path stays mounted in the hub).
    Retire { allow_critical: bool },
    /// Drop an unmounted tombstone after `evict_owned` durably cleared its remembered hub identity.
    EvictForgotten,
}

/// Index-maintenance delta produced by a successful [`step`].
pub(super) enum SlotDelta {
    /// No active binding was added, removed, or re-keyed.
    None,
    /// A binding is now active at this path.
    Installed {
        previous: Option<Box<ActiveBinding>>,
        was_tombstone: bool,
    },
    /// An active binding's registered schemas and possibly `ThingId` were refreshed.
    Refreshed {
        unique_id: String,
        old_id: ThingId,
        new_id: ThingId,
    },
    /// An active binding became a tombstone (`Retired` or `Unmounted`).
    Deactivated(Box<ActiveBinding>),
    /// An unmounted, forgotten tombstone was evicted and the slot is now vacant.
    Evicted,
}

/// Why [`step`] refused a transition (leaving the slot unchanged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SlotError {
    /// Attempted to overwrite or refresh an active binding with a different identity.
    ActiveIdentityMismatch,
    /// Attempted to downgrade a critical entity to a non-critical component.
    CriticalDowngrade,
    /// Attempted to restore a tombstone's `unique_id` from a different `topic_key`.
    TombstoneTopicMismatch,
    /// Attempted to commit a foreign `unique_id` onto a `Retired` slot before rotation.
    RotationRequired,
    /// `HardwareReplaced` kept the existing `ThingId`, or `CommitMount` on `Rotated` did not
    /// match the freshly rotated `ThingId`.
    RotationIdentityMismatch,
    /// Attempted to retire a critical binding without `allow_critical`.
    CriticalRetireDenied,
    /// Event is illegal or stale for the slot's current state.
    InvalidTransition,
}

/// Result of [`step`], always returning the slot to store back (unchanged on `Err`).
pub(super) struct StepOutcome {
    pub(super) next: Option<MountSlot>,
    pub(super) result: Result<SlotDelta, SlotError>,
}

/// Pure, exhaustive transition function over `(SlotState, SlotEvent)`.
pub(super) fn step(current: Option<MountSlot>, event: SlotEvent) -> StepOutcome {
    let state = SlotState::from(current);
    let (next, result) = match (state, event) {
        (SlotState::Vacant, SlotEvent::CommitMount(new)) => (
            SlotState::Active(Box::new(new.into_active())),
            Ok(SlotDelta::Installed {
                previous: None,
                was_tombstone: false,
            }),
        ),
        (SlotState::Active(mut old), SlotEvent::CommitMount(new)) => {
            if old.config.unique_id != new.config.unique_id || old.topic_key != new.topic_key {
                (SlotState::Active(old), Err(SlotError::ActiveIdentityMismatch))
            } else if old.is_critical() && !new.config.component.is_critical() {
                (SlotState::Active(old), Err(SlotError::CriticalDowngrade))
            } else {
                let mut binding = new.into_active();
                if old.emitted == binding.emitted && old.accepted == binding.accepted {
                    if old.config.availability == binding.config.availability
                        && old.config.availability_mode == binding.config.availability_mode
                    {
                        binding.availability = std::mem::take(&mut old.availability);
                    }
                    binding.cached_state = std::mem::take(&mut old.cached_state);
                }
                (
                    SlotState::Active(Box::new(binding)),
                    Ok(SlotDelta::Installed {
                        previous: Some(old),
                        was_tombstone: false,
                    }),
                )
            }
        }
        (SlotState::Retired(retired), SlotEvent::CommitMount(new)) => {
            // A different `unique_id` must first rotate hardware identity via
            // `HardwareReplaced` (`Retired` -> `Rotated` -> `CommitMount`).
            if retired.tombstone.unique_id != new.config.unique_id {
                (SlotState::Retired(retired), Err(SlotError::RotationRequired))
            } else if let Err(err) = retired.tombstone.check_same_identity(&new) {
                (SlotState::Retired(retired), Err(err))
            } else {
                (
                    SlotState::Active(Box::new(new.into_active())),
                    Ok(SlotDelta::Installed {
                        previous: None,
                        was_tombstone: true,
                    }),
                )
            }
        }
        (SlotState::Rotated(rotated), SlotEvent::CommitMount(new)) => {
            if new.thing_id != rotated.tombstone.thing_id {
                (
                    SlotState::Rotated(rotated),
                    Err(SlotError::RotationIdentityMismatch),
                )
            } else if rotated.tombstone.unique_id == new.config.unique_id {
                match rotated.tombstone.check_same_identity(&new) {
                    Ok(()) => (
                        SlotState::Active(Box::new(new.into_active())),
                        Ok(SlotDelta::Installed {
                            previous: None,
                            was_tombstone: true,
                        }),
                    ),
                    Err(err) => (SlotState::Rotated(rotated), Err(err)),
                }
            } else {
                (
                    SlotState::Active(Box::new(new.into_active())),
                    Ok(SlotDelta::Installed {
                        previous: None,
                        was_tombstone: true,
                    }),
                )
            }
        }
        (SlotState::Unmounted(tombstone), SlotEvent::CommitMount(new)) => {
            // A different `unique_id` must first remount and rotate hardware identity
            // (`RemountedBeforeReplace` -> `Retired` -> `HardwareReplaced` -> `Rotated` -> `CommitMount`).
            if tombstone.unique_id != new.config.unique_id {
                (SlotState::Unmounted(tombstone), Err(SlotError::InvalidTransition))
            } else if let Err(err) = tombstone.check_same_identity(&new) {
                (SlotState::Unmounted(tombstone), Err(err))
            } else {
                (
                    SlotState::Active(Box::new(new.into_active())),
                    Ok(SlotDelta::Installed {
                        previous: None,
                        was_tombstone: true,
                    }),
                )
            }
        }

        (
            SlotState::Active(mut binding),
            SlotEvent::CommitRefresh {
                unique_id,
                thing_id,
                emitted,
                accepted,
            },
        ) => {
            if binding.config.unique_id != unique_id {
                (
                    SlotState::Active(binding),
                    Err(SlotError::ActiveIdentityMismatch),
                )
            } else {
                let old_id = binding.thing_id;
                binding.thing_id = thing_id;
                binding.emitted = emitted;
                binding.accepted = accepted;
                (
                    SlotState::Active(binding),
                    Ok(SlotDelta::Refreshed {
                        unique_id,
                        old_id,
                        new_id: thing_id,
                    }),
                )
            }
        }
        (SlotState::Vacant, SlotEvent::CommitRefresh { .. }) => {
            (SlotState::Vacant, Err(SlotError::InvalidTransition))
        }
        (SlotState::Retired(retired), SlotEvent::CommitRefresh { .. }) => {
            (SlotState::Retired(retired), Err(SlotError::InvalidTransition))
        }
        (SlotState::Rotated(rotated), SlotEvent::CommitRefresh { .. }) => {
            (SlotState::Rotated(rotated), Err(SlotError::InvalidTransition))
        }
        (SlotState::Unmounted(tombstone), SlotEvent::CommitRefresh { .. }) => (
            SlotState::Unmounted(tombstone),
            Err(SlotError::InvalidTransition),
        ),

        (SlotState::Retired(mut retired), SlotEvent::HardwareReplaced { new_id }) => {
            if new_id == retired.tombstone.thing_id {
                (
                    SlotState::Retired(retired),
                    Err(SlotError::RotationIdentityMismatch),
                )
            } else {
                retired.tombstone.thing_id = new_id;
                (SlotState::Rotated(retired), Ok(SlotDelta::None))
            }
        }
        (SlotState::Rotated(mut rotated), SlotEvent::HardwareReplaced { new_id }) => {
            if new_id == rotated.tombstone.thing_id {
                (
                    SlotState::Rotated(rotated),
                    Err(SlotError::RotationIdentityMismatch),
                )
            } else {
                rotated.tombstone.thing_id = new_id;
                (SlotState::Rotated(rotated), Ok(SlotDelta::None))
            }
        }
        (SlotState::Vacant, SlotEvent::HardwareReplaced { .. }) => {
            (SlotState::Vacant, Err(SlotError::InvalidTransition))
        }
        (SlotState::Active(binding), SlotEvent::HardwareReplaced { .. }) => {
            (SlotState::Active(binding), Err(SlotError::InvalidTransition))
        }
        (SlotState::Unmounted(tombstone), SlotEvent::HardwareReplaced { .. }) => (
            SlotState::Unmounted(tombstone),
            Err(SlotError::InvalidTransition),
        ),

        (SlotState::Unmounted(mut tombstone), SlotEvent::RemountedBeforeReplace { thing_id }) => {
            // Transient remount always carries empty schemas and preserves the original
            // tombstone's criticality so a failed rotation cannot taint the old identity.
            tombstone.thing_id = thing_id;
            (
                SlotState::Retired(RetiredMount {
                    tombstone,
                    emitted: Vec::new(),
                    accepted: Vec::new(),
                }),
                Ok(SlotDelta::None),
            )
        }
        (SlotState::Vacant, SlotEvent::RemountedBeforeReplace { .. }) => {
            (SlotState::Vacant, Err(SlotError::InvalidTransition))
        }
        (SlotState::Active(binding), SlotEvent::RemountedBeforeReplace { .. }) => {
            (SlotState::Active(binding), Err(SlotError::InvalidTransition))
        }
        (SlotState::Retired(retired), SlotEvent::RemountedBeforeReplace { .. }) => {
            (SlotState::Retired(retired), Err(SlotError::InvalidTransition))
        }
        (SlotState::Rotated(rotated), SlotEvent::RemountedBeforeReplace { .. }) => {
            (SlotState::Rotated(rotated), Err(SlotError::InvalidTransition))
        }

        (SlotState::Active(binding), SlotEvent::UnmountedOnRefreshFailure) => {
            let tombstone = Tombstone::from_active(&binding);
            (
                SlotState::Unmounted(tombstone),
                Ok(SlotDelta::Deactivated(binding)),
            )
        }
        (SlotState::Retired(retired), SlotEvent::UnmountedOnRefreshFailure) => {
            (SlotState::Unmounted(retired.tombstone), Ok(SlotDelta::None))
        }
        (SlotState::Rotated(rotated), SlotEvent::UnmountedOnRefreshFailure) => {
            (SlotState::Unmounted(rotated.tombstone), Ok(SlotDelta::None))
        }
        (SlotState::Vacant, SlotEvent::UnmountedOnRefreshFailure) => {
            (SlotState::Vacant, Err(SlotError::InvalidTransition))
        }
        (SlotState::Unmounted(tombstone), SlotEvent::UnmountedOnRefreshFailure) => (
            SlotState::Unmounted(tombstone),
            Err(SlotError::InvalidTransition),
        ),

        (SlotState::Active(binding), SlotEvent::Retire { allow_critical }) => {
            if !allow_critical && binding.is_critical() {
                (
                    SlotState::Active(binding),
                    Err(SlotError::CriticalRetireDenied),
                )
            } else {
                let retired = RetiredMount::from_active(&binding);
                (
                    SlotState::Retired(retired),
                    Ok(SlotDelta::Deactivated(binding)),
                )
            }
        }
        (SlotState::Vacant, SlotEvent::Retire { .. }) => {
            (SlotState::Vacant, Err(SlotError::InvalidTransition))
        }
        (SlotState::Retired(retired), SlotEvent::Retire { .. }) => {
            (SlotState::Retired(retired), Err(SlotError::InvalidTransition))
        }
        (SlotState::Rotated(rotated), SlotEvent::Retire { .. }) => {
            (SlotState::Rotated(rotated), Err(SlotError::InvalidTransition))
        }
        (SlotState::Unmounted(tombstone), SlotEvent::Retire { .. }) => (
            SlotState::Unmounted(tombstone),
            Err(SlotError::InvalidTransition),
        ),

        (SlotState::Unmounted(_), SlotEvent::EvictForgotten) => {
            (SlotState::Vacant, Ok(SlotDelta::Evicted))
        }
        (SlotState::Vacant, SlotEvent::EvictForgotten) => {
            (SlotState::Vacant, Err(SlotError::InvalidTransition))
        }
        (SlotState::Active(binding), SlotEvent::EvictForgotten) => {
            (SlotState::Active(binding), Err(SlotError::InvalidTransition))
        }
        (SlotState::Retired(retired), SlotEvent::EvictForgotten) => {
            (SlotState::Retired(retired), Err(SlotError::InvalidTransition))
        }
        (SlotState::Rotated(rotated), SlotEvent::EvictForgotten) => {
            (SlotState::Rotated(rotated), Err(SlotError::InvalidTransition))
        }
    };
    StepOutcome {
        next: next.into(),
        result,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::discovery::DiscoveryTopic;
    use crate::schemas;

    fn make_binding(component: &str, object_id: &str, uid: &str, path: &str) -> NewBinding {
        let raw_topic = format!("homeassistant/{component}/{object_id}/config");
        let topic = DiscoveryTopic::parse(&raw_topic, "homeassistant").unwrap();
        let config = DiscoveryConfig::from_value(
            &topic,
            &json!({
                "unique_id": uid,
                "state_topic": format!("{uid}/state"),
                "command_topic": format!("{uid}/set"),
            }),
        )
        .unwrap();
        let (emitted, accepted) = schemas::schemas_for_config(&config, true);
        NewBinding {
            topic_key: topic.topic_key(),
            thing_id: ThingId::mint(),
            path: Path::new(path).unwrap(),
            config,
            raw_command_topics: BTreeSet::new(),
            emitted,
            accepted,
        }
    }

    #[test]
    fn illegal_and_stale_transitions_preserve_slot_state() {
        let id = ThingId::mint();
        // Vacant rejects every event except CommitMount.
        for ev in [
            SlotEvent::CommitRefresh {
                unique_id: "a".into(),
                thing_id: id,
                emitted: vec![],
                accepted: vec![],
            },
            SlotEvent::HardwareReplaced { new_id: id },
            SlotEvent::RemountedBeforeReplace { thing_id: id },
            SlotEvent::UnmountedOnRefreshFailure,
            SlotEvent::Retire {
                allow_critical: true,
            },
            SlotEvent::EvictForgotten,
        ] {
            let out = step(None, ev);
            assert!(out.next.is_none());
            assert_eq!(out.result.err(), Some(SlotError::InvalidTransition));
        }

        // Active rejects foreign overwrite, topic_key mismatch, downgrade, and stale events.
        let lock = make_binding("lock", "front", "lock_1", "/test/front");
        let lock_id = lock.thing_id;
        let lock_key = lock.topic_key.clone();
        let mut slot = step(None, SlotEvent::CommitMount(Box::new(lock))).next;

        let other = make_binding("switch", "front", "sw_1", "/test/front");
        let out = step(slot, SlotEvent::CommitMount(Box::new(other)));
        assert_eq!(out.result.err(), Some(SlotError::ActiveIdentityMismatch));
        slot = out.next;

        let mut same_uid_other_key = make_binding("lock", "other", "lock_1", "/test/front");
        same_uid_other_key.thing_id = lock_id;
        let out = step(slot, SlotEvent::CommitMount(Box::new(same_uid_other_key)));
        assert_eq!(out.result.err(), Some(SlotError::ActiveIdentityMismatch));
        slot = out.next;

        let mut downgrade = make_binding("switch", "front", "lock_1", "/test/front");
        downgrade.topic_key = lock_key.clone();
        let out = step(slot, SlotEvent::CommitMount(Box::new(downgrade)));
        assert_eq!(out.result.err(), Some(SlotError::CriticalDowngrade));
        slot = out.next;

        let out = step(
            slot,
            SlotEvent::CommitRefresh {
                unique_id: "sw_1".into(),
                thing_id: id,
                emitted: vec![],
                accepted: vec![],
            },
        );
        assert_eq!(out.result.err(), Some(SlotError::ActiveIdentityMismatch));
        slot = out.next;

        for ev in [
            SlotEvent::HardwareReplaced { new_id: id },
            SlotEvent::RemountedBeforeReplace { thing_id: id },
            SlotEvent::EvictForgotten,
        ] {
            let out = step(slot, ev);
            assert_eq!(out.result.err(), Some(SlotError::InvalidTransition));
            slot = out.next;
        }

        let out = step(
            slot,
            SlotEvent::Retire {
                allow_critical: false,
            },
        );
        assert_eq!(out.result.err(), Some(SlotError::CriticalRetireDenied));
        assert_eq!(out.next.as_ref().unwrap().active().unwrap().thing_id(), lock_id);

        // Retire -> Retired rejects stale events, eviction, unrotated foreign commits,
        // unchanged rotation, and same-uid takeover/downgrade.
        let mut retired = step(
            out.next,
            SlotEvent::Retire {
                allow_critical: true,
            },
        )
        .next;
        for ev in [
            SlotEvent::CommitRefresh {
                unique_id: "lock_1".into(),
                thing_id: id,
                emitted: vec![],
                accepted: vec![],
            },
            SlotEvent::RemountedBeforeReplace { thing_id: id },
            SlotEvent::Retire {
                allow_critical: true,
            },
            SlotEvent::EvictForgotten,
        ] {
            let out = step(retired, ev);
            assert_eq!(out.result.err(), Some(SlotError::InvalidTransition));
            assert!(matches!(out.next.as_ref().unwrap().view(), SlotView::Retired(_)));
            retired = out.next;
        }
        let takeover = make_binding("lock", "other", "lock_1", "/test/front");
        let out = step(retired, SlotEvent::CommitMount(Box::new(takeover)));
        assert_eq!(out.result.err(), Some(SlotError::TombstoneTopicMismatch));
        retired = out.next;

        // Direct foreign CommitMount on Retired is rejected with both unchanged and fresh IDs.
        let mut foreign_same_id = make_binding("switch", "front", "sw_1", "/test/front");
        foreign_same_id.thing_id = lock_id;
        let out = step(retired, SlotEvent::CommitMount(Box::new(foreign_same_id)));
        assert_eq!(out.result.err(), Some(SlotError::RotationRequired));
        assert!(matches!(out.next.as_ref().unwrap().view(), SlotView::Retired(_)));
        retired = out.next;

        let foreign_new_id = make_binding("switch", "front", "sw_1", "/test/front");
        let out = step(retired, SlotEvent::CommitMount(Box::new(foreign_new_id)));
        assert_eq!(out.result.err(), Some(SlotError::RotationRequired));
        assert!(matches!(out.next.as_ref().unwrap().view(), SlotView::Retired(_)));
        retired = out.next;

        // HardwareReplaced with the unchanged ThingId is rejected and stays Retired.
        let out = step(retired, SlotEvent::HardwareReplaced { new_id: lock_id });
        assert_eq!(out.result.err(), Some(SlotError::RotationIdentityMismatch));
        assert!(matches!(out.next.as_ref().unwrap().view(), SlotView::Retired(_)));
        retired = out.next;

        // Retired -> Unmounted rejects direct foreign CommitMount and stale events.
        let mut unmounted = step(retired, SlotEvent::UnmountedOnRefreshFailure).next;
        assert!(matches!(
            unmounted.as_ref().unwrap().view(),
            SlotView::Unmounted(_)
        ));
        for ev in [
            SlotEvent::CommitRefresh {
                unique_id: "lock_1".into(),
                thing_id: id,
                emitted: vec![],
                accepted: vec![],
            },
            SlotEvent::HardwareReplaced { new_id: id },
            SlotEvent::UnmountedOnRefreshFailure,
            SlotEvent::Retire {
                allow_critical: true,
            },
            SlotEvent::CommitMount(Box::new(make_binding(
                "switch",
                "front",
                "sw_1",
                "/test/front",
            ))),
        ] {
            let out = step(unmounted, ev);
            assert_eq!(out.result.err(), Some(SlotError::InvalidTransition));
            assert!(matches!(
                out.next.as_ref().unwrap().view(),
                SlotView::Unmounted(_)
            ));
            unmounted = out.next;
        }

        // Same-uid downgrade on Unmounted is also refused.
        let mut downgrade = make_binding("switch", "front", "lock_1", "/test/front");
        downgrade.topic_key = lock_key;
        let out = step(unmounted, SlotEvent::CommitMount(Box::new(downgrade)));
        assert_eq!(out.result.err(), Some(SlotError::CriticalDowngrade));
        assert!(matches!(
            out.next.as_ref().unwrap().view(),
            SlotView::Unmounted(_)
        ));
    }

    #[test]
    fn rotated_slot_enforces_matching_id_and_allows_eviction() {
        let lock = make_binding("lock", "front", "lock_1", "/test/front");
        let lock_id = lock.thing_id;
        let lock_key = lock.topic_key.clone();
        let active = step(None, SlotEvent::CommitMount(Box::new(lock))).next;
        let retired = step(
            active,
            SlotEvent::Retire {
                allow_critical: true,
            },
        )
        .next;
        let rotated_id = ThingId::mint();
        let out = step(retired, SlotEvent::HardwareReplaced { new_id: rotated_id });
        assert!(out.result.is_ok());
        let mut rotated = out.next;
        assert!(matches!(
            rotated.as_ref().unwrap().view(),
            SlotView::Rotated(_)
        ));

        // Stale events are rejected.
        for ev in [
            SlotEvent::CommitRefresh {
                unique_id: "lock_1".into(),
                thing_id: rotated_id,
                emitted: vec![],
                accepted: vec![],
            },
            SlotEvent::RemountedBeforeReplace {
                thing_id: rotated_id,
            },
            SlotEvent::Retire {
                allow_critical: true,
            },
        ] {
            let out = step(rotated, ev);
            assert_eq!(out.result.err(), Some(SlotError::InvalidTransition));
            assert!(matches!(out.next.as_ref().unwrap().view(), SlotView::Rotated(_)));
            rotated = out.next;
        }

        // Unchanged re-rotation is rejected.
        let out = step(rotated, SlotEvent::HardwareReplaced { new_id: rotated_id });
        assert_eq!(out.result.err(), Some(SlotError::RotationIdentityMismatch));
        rotated = out.next;

        // Foreign commit with the old or an unrelated ThingId is rejected.
        for wrong_id in [lock_id, ThingId::mint()] {
            let mut foreign = make_binding("switch", "front", "sw_1", "/test/front");
            foreign.thing_id = wrong_id;
            let out = step(rotated, SlotEvent::CommitMount(Box::new(foreign)));
            assert_eq!(out.result.err(), Some(SlotError::RotationIdentityMismatch));
            assert!(matches!(out.next.as_ref().unwrap().view(), SlotView::Rotated(_)));
            rotated = out.next;
        }

        // Same-uid takeover and downgrade stay rejected even with the rotated ThingId.
        let mut takeover = make_binding("lock", "other", "lock_1", "/test/front");
        takeover.thing_id = rotated_id;
        let out = step(rotated, SlotEvent::CommitMount(Box::new(takeover)));
        assert_eq!(out.result.err(), Some(SlotError::TombstoneTopicMismatch));
        rotated = out.next;

        let mut downgrade = make_binding("switch", "front", "lock_1", "/test/front");
        downgrade.topic_key = lock_key;
        downgrade.thing_id = rotated_id;
        let out = step(rotated, SlotEvent::CommitMount(Box::new(downgrade)));
        assert_eq!(out.result.err(), Some(SlotError::CriticalDowngrade));
        rotated = out.next;

        // Eviction is rejected while still mounted (Rotated) and accepted only from Unmounted.
        let out = step(rotated, SlotEvent::EvictForgotten);
        assert_eq!(out.result.err(), Some(SlotError::InvalidTransition));
        assert!(matches!(out.next.as_ref().unwrap().view(), SlotView::Rotated(_)));

        let unmounted = step(out.next, SlotEvent::UnmountedOnRefreshFailure).next;
        assert!(matches!(
            unmounted.as_ref().unwrap().view(),
            SlotView::Unmounted(_)
        ));
        let out = step(unmounted, SlotEvent::EvictForgotten);
        assert!(matches!(out.result, Ok(SlotDelta::Evicted)));
        assert!(out.next.is_none());
    }

    #[test]
    fn unmounted_foreign_replacement_requires_remount_then_rotation_then_commit() {
        let sw = make_binding("switch", "plug", "sw_1", "/test/plug");
        let active = step(None, SlotEvent::CommitMount(Box::new(sw))).next;
        let unmounted = step(active, SlotEvent::UnmountedOnRefreshFailure).next;
        let remounted_id = ThingId::mint();
        let out = step(
            unmounted,
            SlotEvent::RemountedBeforeReplace {
                thing_id: remounted_id,
            },
        );
        assert!(out.result.is_ok());
        match out.next.as_ref().unwrap().view() {
            SlotView::Retired(r) => {
                assert_eq!(r.tombstone().thing_id(), remounted_id);
                assert!(r.emitted().is_empty());
                assert!(r.accepted().is_empty());
                assert!(!r.tombstone().is_critical());
            }
            SlotView::Active(_) | SlotView::Rotated(_) | SlotView::Unmounted(_) => {
                panic!("expected Retired")
            }
        }
        let mut unrotated = make_binding("lock", "plug", "lock_2", "/test/plug");
        unrotated.thing_id = remounted_id;
        let out = step(out.next, SlotEvent::CommitMount(Box::new(unrotated)));
        assert_eq!(out.result.err(), Some(SlotError::RotationRequired));

        let rotated_id = ThingId::mint();
        let out = step(out.next, SlotEvent::HardwareReplaced { new_id: rotated_id });
        assert!(out.result.is_ok());
        assert!(matches!(
            out.next.as_ref().unwrap().view(),
            SlotView::Rotated(_)
        ));
        let mut replacement = make_binding("lock", "plug", "lock_2", "/test/plug");
        replacement.thing_id = rotated_id;
        let out = step(out.next, SlotEvent::CommitMount(Box::new(replacement)));
        assert!(matches!(
            out.result,
            Ok(SlotDelta::Installed {
                previous: None,
                was_tombstone: true
            })
        ));
        assert_eq!(
            out.next.as_ref().unwrap().active().unwrap().thing_id(),
            rotated_id
        );
    }
}
