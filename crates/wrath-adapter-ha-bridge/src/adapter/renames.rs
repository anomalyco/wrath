//! Live wire-id renames: the mounted Thing follows its object instead of being replaced.
use super::*;
use crate::protocol::{HaEventEnvelope, HaRegistryRename};

const STATE_CHANGED: &str = "state_changed";
const REGISTRY_UPDATED: &str = "entity_registry_updated";

/// One rename Home Assistant announced. `reflected` marks a rename that the registry in
/// hand already shows.
struct Rename {
    old: String,
    new: String,
    reflected: bool,
}

/// The live event subscriptions of one connection.
#[derive(Debug, Clone, Copy)]
pub(super) struct Subscriptions {
    states: u64,
    registry: u64,
}

impl Subscriptions {
    pub(super) fn states(self) -> u64 {
        self.states
    }

    /// Adds rename events beside the `state_changed` subscription. A server that refuses
    /// them still syncs.
    pub(super) async fn follow_renames(
        states: u64,
        reader: &mut SnapshotReader<'_>,
    ) -> Result<Self, BridgeError> {
        let registry = *reader.next_id;
        let reply = reader
            .request(|id| HaClientMessage::SubscribeEvents {
                id,
                event_type: Some(REGISTRY_UPDATED.into()),
            })
            .await?;
        if let Err(err) = reply {
            debug!(code = %err.code, "Home Assistant renames unavailable");
        }
        Ok(Self { states, registry })
    }

    /// Carries out the renames in buffered `events` before any snapshot state is mounted, so
    /// that each state finds its own registry entry and mount. The first `reflected` events
    /// predate a fresh registry, which already shows their renames. Every rename takes
    /// effect and leaves no outdated mount on either of its ids. Returns the events left
    /// to replay, without state changes of ids that have since changed hands.
    pub(super) fn settle_renames(
        self,
        state: &mut BridgeRegistryState,
        events: Vec<HaServerMessage>,
        reflected: usize,
        retire: impl FnMut(&mut BridgeRegistryState, &str),
    ) -> Vec<HaServerMessage> {
        let mut renames = Vec::new();
        // Per renamed id: the index of its last rename and whether that rename vacated it.
        let mut last = HashMap::new();
        for (index, message) in events.iter().enumerate() {
            let HaServerMessage::Event { id, event } = message else {
                continue;
            };
            if !self.is_registry(*id, event) {
                continue;
            }
            let Some((old, new)) = HaRegistryRename::parse(event.data.clone()) else {
                continue;
            };
            last.insert(old.clone(), (index, true));
            last.insert(new.clone(), (index, false));
            renames.push(Rename {
                old,
                new,
                reflected: index < reflected,
            });
        }
        if renames.is_empty() {
            return events;
        }
        state.carry_out_renames(&renames, retire);
        events
            .into_iter()
            .enumerate()
            .filter(|(index, message)| {
                let HaServerMessage::Event { id, event } = message else {
                    return true;
                };
                if self.is_registry(*id, event) {
                    return false;
                }
                if *id != self.states || event.event_type != STATE_CHANGED {
                    return true;
                }
                let Ok(change) = serde_json::from_value::<HaStateChangedData>(event.data.clone())
                else {
                    return true;
                };
                let Some((renamed, vacated)) = last.get_mut(&change.ha_id) else {
                    return true;
                };
                if *index < *renamed {
                    return false;
                }
                // The removal that follows a rename belongs to the object that left. Its
                // mount has either moved away or been retired already.
                !(std::mem::take(vacated) && change.new_state.is_none())
            })
            .map(|(_, message)| message)
            .collect()
    }

    fn is_registry(self, id: u64, event: &HaEventEnvelope) -> bool {
        id == self.registry && event.event_type == REGISTRY_UPDATED
    }
}

impl HaBridgeAdapter {
    pub(super) fn apply_event(
        &self,
        ctx: &AdapterContext,
        state: &mut BridgeRegistryState,
        subscriptions: Subscriptions,
        id: u64,
        event: HaEventEnvelope,
    ) {
        if id == subscriptions.states && event.event_type == STATE_CHANGED {
            self.apply_change(ctx, state, event.data);
        } else if subscriptions.is_registry(id, &event) {
            if let Some((old, new)) = HaRegistryRename::parse(event.data) {
                let rename = Rename {
                    old,
                    new,
                    reflected: false,
                };
                state.carry_out_renames(&[rename], |state, ha_id| self.retire(ctx, state, ha_id));
            }
        }
    }
}

impl BridgeRegistryState {
    /// Advances the registry through `renames` and then seats every mount they touch where
    /// its object ended up, keeping the Thing. Home Assistant renames only onto a free id,
    /// so whatever else is recorded at a destination is outdated.
    ///
    /// A mount with a stable key goes where the registry places that key. One without
    /// follows the chain of renames from its id. A mount whose object is gone, or whose
    /// id now belongs to other hardware, is retired before any state can bind to it.
    fn carry_out_renames(&mut self, renames: &[Rename], mut retire: impl FnMut(&mut Self, &str)) {
        for rename in renames.iter().filter(|rename| !rename.reflected) {
            self.registry.remove(&rename.new);
            if let Some(mut item) = self.registry.remove(&rename.old) {
                item.ha_id.clone_from(&rename.new);
                self.registry.insert(rename.new.clone(), item);
            }
        }
        let key_at = |ha_id: &str| stable_ha_key(ha_id, self.registry.get(ha_id));

        // For each renamed id: where the object holding it before the renames ended up.
        let mut ends: HashMap<&str, Option<&str>> = HashMap::new();
        for rename in renames.iter().rev() {
            let end = ends
                .get(rename.new.as_str())
                .copied()
                .unwrap_or(Some(rename.new.as_str()));
            ends.insert(rename.new.as_str(), None);
            ends.insert(rename.old.as_str(), end);
        }

        let mut pending = Vec::new();
        for ha_id in ends.keys() {
            pending.extend(self.mounts.key_for(ha_id).map(str::to_owned));
            let key = key_at(ha_id);
            if is_stable(&key) && self.mounts.binding(&key).is_some() {
                pending.push(key);
            }
        }
        if pending.is_empty() {
            return;
        }
        let mut homes: HashMap<String, &str> = HashMap::new();
        for (ha_id, item) in &self.registry {
            let key = stable_ha_key(ha_id, Some(item));
            if is_stable(&key) {
                let home = homes.entry(key).or_insert(ha_id.as_str());
                *home = (*home).min(ha_id.as_str());
            }
        }

        let mut settled: HashMap<String, Option<String>> = HashMap::new();
        while let Some(key) = pending.pop() {
            if settled.contains_key(&key) {
                continue;
            }
            let Some(mount) = self.mounts.binding(&key) else {
                continue;
            };
            let destination = if is_stable(&key) {
                homes.get(&key).copied()
            } else {
                let end = ends.get(mount.ha_id.as_str()).copied().flatten();
                end.filter(|end| {
                    let owner = key_at(end);
                    !is_stable(&owner) || self.mounts.binding(&owner).is_none()
                })
            };
            if let Some(to) = destination {
                pending.extend(self.mounts.key_for(to).map(str::to_owned));
            }
            settled.insert(key, destination.map(str::to_owned));
        }

        let mut moves = Vec::new();
        let mut gone = Vec::new();
        for (key, destination) in settled {
            match destination {
                Some(to) => {
                    let next = key_at(&to);
                    moves.push((key, next, to));
                }
                None => gone.extend(self.mounts.binding(&key).map(|m| m.ha_id.clone())),
            }
        }
        gone.sort_unstable();
        for ha_id in gone {
            retire(self, &ha_id);
        }
        self.mounts.reseat(moves);
    }
}

fn is_stable(key: &str) -> bool {
    key.starts_with("uid:")
}
#[cfg(test)]
mod tests {
    use super::*;

    const SUBSCRIPTIONS: Subscriptions = Subscriptions {
        states: 1,
        registry: 2,
    };

    fn register(state: &mut BridgeRegistryState, ha_id: &str, uid: &str) {
        state.registry.insert(
            ha_id.into(),
            HaRegistryItem {
                ha_id: ha_id.into(),
                unique_id: Some(uid.into()),
                platform: Some("tuya".into()),
                area_id: Some("hall".into()),
                ..HaRegistryItem::default()
            },
        );
    }

    fn move_entry(state: &mut BridgeRegistryState, old: &str, new: &str) {
        let mut item = state.registry.remove(old).unwrap();
        item.ha_id = new.into();
        state.registry.insert(new.into(), item);
    }

    fn mount(state: &mut BridgeRegistryState, ha_id: &str, uid: Option<&str>) -> ThingId {
        if let Some(uid) = uid {
            register(state, ha_id, uid);
        }
        let thing_id = ThingId::mint();
        state.mounts.put(
            None,
            stable_ha_key(ha_id, state.registry.get(ha_id)),
            ThingBinding {
                thing_id,
                path: Path::new(format!("/test/{ha_id}")).unwrap(),
                ha_id: ha_id.into(),
                domain: HaDomain::Lock,
                temperature_unit: None,
                supports_brightness: false,
                base_area: None,
                base_leaf: "unit".into(),
            },
        );
        thing_id
    }

    fn forget(state: &mut BridgeRegistryState, ha_id: &str) {
        assert!(state.mounts.retire(ha_id).is_some());
    }

    fn rename(state: &mut BridgeRegistryState, old: &str, new: &str) {
        let rename = Rename {
            old: old.into(),
            new: new.into(),
            reflected: false,
        };
        state.carry_out_renames(&[rename], forget);
    }

    fn at(state: &BridgeRegistryState, thing: ThingId) -> Option<&str> {
        state.binding_by_thing(thing).map(|b| b.ha_id.as_str())
    }

    fn event(id: u64, event_type: &str, data: Value) -> HaServerMessage {
        HaServerMessage::Event {
            id,
            event: HaEventEnvelope {
                event_type: event_type.into(),
                data,
                time_fired: None,
                origin: None,
                context: None,
            },
        }
    }

    fn change(ha_id: &str, live: bool) -> HaServerMessage {
        let data = HaStateChangedData {
            ha_id: ha_id.into(),
            old_state: None,
            new_state: live.then(|| HaStateObject::new(ha_id, "locked", json!({}))),
        };
        event(1, STATE_CHANGED, serde_json::to_value(data).unwrap())
    }

    fn burst(old: &str, new: &str) -> [HaServerMessage; 3] {
        let data = json!({ "action": "update", "entity_id": new, "old_entity_id": old });
        [
            event(2, REGISTRY_UPDATED, data),
            change(old, false),
            change(new, true),
        ]
    }

    #[test]
    fn only_a_rename_within_one_domain_parses() {
        let event = |action: &str, old: Option<&str>, new: &str| {
            HaRegistryRename::parse(json!({
                "action": action, "entity_id": new, "old_entity_id": old, "changes": {}
            }))
        };
        assert_eq!(
            event("update", Some("lock.a"), "lock.b"),
            Some(("lock.a".to_string(), "lock.b".to_string()))
        );
        assert_eq!(event("update", None, "lock.b"), None);
        assert_eq!(event("update", Some("lock.a"), "switch.a"), None);
        assert_eq!(event("update", Some("lock.a"), "lock.a"), None);
        assert_eq!(event("remove", Some("lock.a"), "lock.b"), None);
    }

    #[test]
    fn a_rename_carries_the_mount_and_registry_entry_along() {
        for uid in [Some("x"), None] {
            let mut state = BridgeRegistryState::default();
            let id = mount(&mut state, "lock.a", uid);
            rename(&mut state, "lock.a", "lock.b");

            assert!(state.mounts.retire("lock.a").is_none());
            assert!(!state.registry.contains_key("lock.a"));
            assert_eq!(state.area_for("lock.b"), uid.map(|_| "hall"));
            let key = stable_ha_key("lock.b", state.registry.get("lock.b"));
            assert_eq!(state.mounts.key_for("lock.b"), Some(key.as_str()));
            assert_eq!(at(&state, id), Some("lock.b"));
        }
    }

    #[test]
    fn a_rename_retires_outdated_mounts_on_either_id() {
        for source in [Some("x"), None] {
            for occupant in [Some("y"), None] {
                // The occupant's registry entry may be left over from before its removal.
                for remembered in [false, true] {
                    let mut state = BridgeRegistryState::default();
                    let a = mount(&mut state, "lock.a", source);
                    let b = mount(&mut state, "lock.b", occupant);
                    if !remembered {
                        state.registry.remove("lock.b");
                    }
                    rename(&mut state, "lock.a", "lock.b");

                    assert_eq!(at(&state, a), Some("lock.b"));
                    assert_eq!(at(&state, b), None);
                    assert_eq!(state.registry.contains_key("lock.b"), source.is_some());
                }
            }
        }

        // Other hardware took over the id the stale mount still holds.
        let mut state = BridgeRegistryState::default();
        let a = mount(&mut state, "lock.a", Some("x"));
        register(&mut state, "lock.a", "z");
        rename(&mut state, "lock.a", "lock.c");
        assert_eq!(at(&state, a), None);
        assert_eq!(
            stable_ha_key("lock.c", state.registry.get("lock.c")),
            "uid:lock:tuya:z"
        );
    }

    #[test]
    fn a_displaced_mount_goes_where_the_registry_places_it() {
        // The two objects traded ids while disconnected; then one is renamed again.
        let mut state = BridgeRegistryState::default();
        let a = mount(&mut state, "lock.a", Some("x"));
        let b = mount(&mut state, "lock.b", Some("y"));
        register(&mut state, "lock.a", "y");
        register(&mut state, "lock.b", "x");
        rename(&mut state, "lock.b", "lock.c");
        assert_eq!(at(&state, a), Some("lock.c"));
        assert_eq!(at(&state, b), Some("lock.a"));

        // The destination's occupant moved elsewhere while disconnected.
        let mut state = BridgeRegistryState::default();
        let a = mount(&mut state, "lock.a", Some("x"));
        let b = mount(&mut state, "lock.b", Some("y"));
        move_entry(&mut state, "lock.b", "lock.c");
        rename(&mut state, "lock.a", "lock.b");
        assert_eq!(at(&state, a), Some("lock.b"));
        assert_eq!(at(&state, b), Some("lock.c"));
    }

    #[test]
    fn renames_buffered_during_sync_settle_before_states_are_mounted() {
        let moves = [("lock.a", "lock.c"), ("lock.b", "lock.a")];
        let other = change("lock.other", true);
        let mut events = vec![change("lock.a", true), other.clone()];
        for (old, new) in moves {
            events.extend(burst(old, new));
        }
        events.push(change("lock.c", false));
        // Stale changes and the removals caused by renames go; later changes, including a
        // real removal of the moved object, are replayed.
        let kept = vec![
            other,
            change("lock.c", true),
            change("lock.a", true),
            change("lock.c", false),
        ];

        for identified in [true, false] {
            // The registry was read before, between and after the two renames.
            for done in 0..=moves.len() {
                let mut state = BridgeRegistryState::default();
                let a = mount(&mut state, "lock.a", identified.then_some("x"));
                let b = mount(&mut state, "lock.b", identified.then_some("y"));
                if identified {
                    for (old, new) in &moves[..done] {
                        move_entry(&mut state, old, new);
                    }
                }
                let left =
                    SUBSCRIPTIONS.settle_renames(&mut state, events.clone(), 2 + 3 * done, forget);

                assert_eq!(left, kept);
                assert_eq!(at(&state, a), Some("lock.c"));
                assert_eq!(at(&state, b), Some("lock.a"));
                for ha_id in ["lock.a", "lock.c"] {
                    let key = stable_ha_key(ha_id, state.registry.get(ha_id));
                    assert_eq!(state.mounts.key_for(ha_id), Some(key.as_str()));
                }
            }
        }
    }

    #[test]
    fn a_buffered_rename_takes_over_the_id_of_an_object_gone_offline() {
        for occupant in [Some("y"), None] {
            for done in [false, true] {
                let mut state = BridgeRegistryState::default();
                let a = mount(&mut state, "lock.a", Some("x"));
                let b = mount(&mut state, "lock.b", occupant);
                state.registry.remove("lock.b");
                if done {
                    move_entry(&mut state, "lock.a", "lock.b");
                }
                let events = burst("lock.a", "lock.b").to_vec();
                let reflected = if done { events.len() } else { 0 };
                let mut retired = Vec::new();
                let left = SUBSCRIPTIONS.settle_renames(&mut state, events, reflected, |s, id| {
                    retired.push(id.to_owned());
                    forget(s, id);
                });

                assert_eq!(left, vec![change("lock.b", true)]);
                assert_eq!(retired, ["lock.b"]);
                assert_eq!(at(&state, a), Some("lock.b"));
                assert_eq!(at(&state, b), None);
                let key = stable_ha_key("lock.b", state.registry.get("lock.b"));
                assert_eq!(key, "uid:lock:tuya:x");
                assert_eq!(state.mounts.resolve("lock.b", &key), Some(key));
            }
        }
    }

    #[test]
    fn a_reflected_rename_of_other_hardware_does_not_carry_a_stale_mount() {
        let mut state = BridgeRegistryState::default();
        let a = mount(&mut state, "lock.a", Some("x"));
        let b = mount(&mut state, "lock.b", None);
        // Offline, x moved away and z took its id before z was renamed.
        move_entry(&mut state, "lock.a", "lock.c");
        register(&mut state, "lock.b", "z");
        let events = burst("lock.a", "lock.b").to_vec();
        let reflected = events.len();
        let left = SUBSCRIPTIONS.settle_renames(&mut state, events, reflected, forget);

        assert_eq!(left, vec![change("lock.b", true)]);
        assert_eq!(at(&state, a), Some("lock.c"));
        assert_eq!(at(&state, b), None);
        assert!(state.mounts.key_for("lock.b").is_none());
    }
}
