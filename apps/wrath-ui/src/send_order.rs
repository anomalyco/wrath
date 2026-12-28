//! Sealed, per-device request queue and optimistic rollback state machine.
//!
//! Every press sends its own request, one at a time per device in the order the person made them.
//! Each queued request carries a monotonic [`SendId`] and its own [`OptimisticWrite`]s, while the
//! device's `Busy` state tracks the single authoritative `confirmed_base` per dirty fact schema.
//! Chained optimistic writes can never overwrite `confirmed_base` with an earlier unconfirmed
//! value, and stale or duplicate settlements are ignored because [`SendId`] is matched strictly.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::Value;

use crate::protocol::SubmitRequestBody;

/// Client-minted monotonic identifier correlating one dispatched device request with its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SendId(u64);

/// One optimistic fact write applied when a device request is enqueued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptimisticWrite {
    pub schema: String,
    /// Value visible right before this write; used solely to seed `confirmed_base` when `schema`
    /// is not already dirty on this device.
    pub previous_visible: Option<Value>,
    pub optimistic: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingSend {
    id: SendId,
    body: SubmitRequestBody,
    writes: Vec<OptimisticWrite>,
    row_scoped: bool,
}

impl PendingSend {
    fn writes_schema(&self, schema: &str) -> bool {
        self.writes.iter().any(|w| w.schema == schema)
    }

    fn touches_schema(&self, schema: &str) -> bool {
        self.body.schema == schema || self.writes_schema(schema)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathState {
    Idle,
    Busy {
        in_flight: Box<PendingSend>,
        waiting: VecDeque<PendingSend>,
        /// Authoritative pre-optimistic (or last confirmed / hub-reported fact) value per dirty
        /// fact schema.
        confirmed_base: BTreeMap<String, Option<Value>>,
        /// Dirty schemas for which an authoritative live fact arrived while the current
        /// `in_flight` request was pending, so its later HTTP ack cannot overwrite that fact.
        observed_during_in_flight: BTreeSet<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathEvent {
    Enqueue { pending: PendingSend },
    Settled { id: SendId, outcome: SendOutcome },
    RollbackInFlight { id: SendId },
    FactObserved { schema: String, value: Value },
}

/// Terminal outcome of one dispatched device request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    Accepted,
    Failed { message: String },
}

/// Events accepted by [`DeviceSendQueues::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueEvent {
    Enqueue {
        body: SubmitRequestBody,
        writes: Vec<OptimisticWrite>,
        /// `true` when a transport failure belongs on the device's own row instead of the banner.
        row_scoped: bool,
    },
    Settled {
        path: String,
        id: SendId,
        outcome: SendOutcome,
    },
    /// Our own request-matched rejection or adapter error is being applied before settlement:
    /// undo the matching in-flight request's un-superseded optimistic writes while keeping the
    /// slot busy until [`QueueEvent::Settled`] finishes it.
    RollbackInFlight {
        path: String,
        id: SendId,
    },
    FactObserved {
        path: String,
        schema: String,
        value: Value,
    },
    /// Session generation changed: drop every in-flight and waiting request, emit
    /// [`QueueEffect::RestoreValue`] for every dirty `confirmed_base` entry, and keep [`SendId`]
    /// strictly monotonic.
    SessionInvalidated,
}

/// Effects emitted by [`DeviceSendQueues::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueEffect {
    Dispatch {
        id: SendId,
        body: SubmitRequestBody,
    },
    RestoreValue {
        path: String,
        schema: String,
        value: Option<Value>,
    },
    /// Authoritative confirmed value for `(path, schema)` changed because an in-flight request
    /// settled or rolled back; keeps any active uncommitted drag origin in sync without bouncing
    /// the visible control.
    ConfirmedBaseUpdated {
        path: String,
        schema: String,
        value: Option<Value>,
    },
    ReportFailure {
        path: String,
        message: String,
        row_scoped: bool,
    },
}

/// Sealed per-device request queues. Only `Busy` entries are stored in `paths`; absent is `Idle`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceSendQueues {
    next_id: u64,
    paths: BTreeMap<String, PathState>,
}

fn waiting_writes_schema(waiting: &VecDeque<PendingSend>, schema: &str) -> bool {
    waiting.iter().any(|pending| pending.writes_schema(schema))
}

fn latest_waiting_write<'a>(waiting: &'a VecDeque<PendingSend>, schema: &str) -> Option<&'a Value> {
    waiting
        .iter()
        .rev()
        .flat_map(|pending| pending.writes.iter().rev())
        .find(|write| write.schema == schema)
        .map(|write| &write.optimistic)
}

fn restore_unwritten(
    path: &str,
    writes: impl IntoIterator<Item = OptimisticWrite>,
    waiting: &VecDeque<PendingSend>,
    confirmed_base: &mut BTreeMap<String, Option<Value>>,
    effects: &mut Vec<QueueEffect>,
) {
    for write in writes {
        if !waiting_writes_schema(waiting, &write.schema)
            && let Some(value) = confirmed_base.remove(&write.schema)
        {
            effects.push(QueueEffect::RestoreValue {
                path: path.to_owned(),
                schema: write.schema.clone(),
                value: value.clone(),
            });
            effects.push(QueueEffect::ConfirmedBaseUpdated {
                path: path.to_owned(),
                schema: write.schema,
                value,
            });
        }
    }
}

/// Pure, exhaustive transition over all `(PathState, PathEvent)` pairs.
fn step_path(state: PathState, path: &str, event: PathEvent) -> (PathState, Vec<QueueEffect>) {
    match (state, event) {
        (PathState::Idle, PathEvent::Enqueue { pending }) => {
            let mut confirmed_base = BTreeMap::new();
            for write in &pending.writes {
                confirmed_base
                    .entry(write.schema.clone())
                    .or_insert_with(|| write.previous_visible.clone());
            }
            let dispatch = QueueEffect::Dispatch {
                id: pending.id,
                body: pending.body.clone(),
            };
            (
                PathState::Busy {
                    in_flight: Box::new(pending),
                    waiting: VecDeque::new(),
                    confirmed_base,
                    observed_during_in_flight: BTreeSet::new(),
                },
                vec![dispatch],
            )
        }
        (
            PathState::Busy {
                in_flight,
                mut waiting,
                mut confirmed_base,
                observed_during_in_flight,
            },
            PathEvent::Enqueue { pending },
        ) => {
            for write in &pending.writes {
                confirmed_base
                    .entry(write.schema.clone())
                    .or_insert_with(|| write.previous_visible.clone());
            }
            waiting.push_back(pending);
            (
                PathState::Busy {
                    in_flight,
                    waiting,
                    confirmed_base,
                    observed_during_in_flight,
                },
                Vec::new(),
            )
        }
        (PathState::Idle, PathEvent::Settled { .. }) => (PathState::Idle, Vec::new()),
        (
            PathState::Busy {
                in_flight,
                mut waiting,
                mut confirmed_base,
                observed_during_in_flight,
            },
            PathEvent::Settled { id, outcome },
        ) => {
            if id != in_flight.id {
                return (
                    PathState::Busy {
                        in_flight,
                        waiting,
                        confirmed_base,
                        observed_during_in_flight,
                    },
                    Vec::new(),
                );
            }
            let mut effects = Vec::new();
            match outcome {
                SendOutcome::Accepted => {
                    for write in in_flight.writes {
                        let observed = observed_during_in_flight.contains(&write.schema);
                        if !observed {
                            effects.push(QueueEffect::ConfirmedBaseUpdated {
                                path: path.to_owned(),
                                schema: write.schema.clone(),
                                value: Some(write.optimistic.clone()),
                            });
                        }
                        if waiting_writes_schema(&waiting, &write.schema) {
                            if !observed {
                                confirmed_base.insert(write.schema, Some(write.optimistic));
                            }
                        } else {
                            confirmed_base.remove(&write.schema);
                        }
                    }
                }
                SendOutcome::Failed { message } => {
                    restore_unwritten(
                        path,
                        in_flight.writes,
                        &waiting,
                        &mut confirmed_base,
                        &mut effects,
                    );
                    if waiting.is_empty() {
                        effects.push(QueueEffect::ReportFailure {
                            path: path.to_owned(),
                            message,
                            row_scoped: in_flight.row_scoped,
                        });
                    }
                }
            }
            match waiting.pop_front() {
                Some(next) => {
                    effects.push(QueueEffect::Dispatch {
                        id: next.id,
                        body: next.body.clone(),
                    });
                    (
                        PathState::Busy {
                            in_flight: Box::new(next),
                            waiting,
                            confirmed_base,
                            observed_during_in_flight: BTreeSet::new(),
                        },
                        effects,
                    )
                }
                None => (PathState::Idle, effects),
            }
        }
        (PathState::Idle, PathEvent::RollbackInFlight { .. }) => (PathState::Idle, Vec::new()),
        (
            PathState::Busy {
                mut in_flight,
                waiting,
                mut confirmed_base,
                observed_during_in_flight,
            },
            PathEvent::RollbackInFlight { id },
        ) => {
            let mut effects = Vec::new();
            if id == in_flight.id {
                restore_unwritten(
                    path,
                    in_flight.writes.drain(..),
                    &waiting,
                    &mut confirmed_base,
                    &mut effects,
                );
            }
            (
                PathState::Busy {
                    in_flight,
                    waiting,
                    confirmed_base,
                    observed_during_in_flight,
                },
                effects,
            )
        }
        (PathState::Idle, PathEvent::FactObserved { .. }) => (PathState::Idle, Vec::new()),
        (
            PathState::Busy {
                in_flight,
                waiting,
                mut confirmed_base,
                mut observed_during_in_flight,
            },
            PathEvent::FactObserved { schema, value },
        ) => {
            let mut effects = Vec::new();
            let in_flight_writes = in_flight.writes_schema(&schema);
            let waiting_write = latest_waiting_write(&waiting, &schema).cloned();
            if in_flight_writes || waiting_write.is_some() {
                confirmed_base.insert(schema.clone(), Some(value));
            }
            if in_flight_writes {
                observed_during_in_flight.insert(schema.clone());
            }
            // A queued request has not been dispatched yet, so keep its optimistic value visible
            // while recording the hub's fact as the authoritative rollback base behind it.
            if let Some(optimistic) = waiting_write {
                effects.push(QueueEffect::RestoreValue {
                    path: path.to_owned(),
                    schema,
                    value: Some(optimistic),
                });
            }
            (
                PathState::Busy {
                    in_flight,
                    waiting,
                    confirmed_base,
                    observed_during_in_flight,
                },
                effects,
            )
        }
    }
}

impl DeviceSendQueues {
    /// `true` while `path` has a request in flight.
    pub fn is_busy(&self, path: &str) -> bool {
        self.paths.contains_key(path)
    }

    /// `true` when at least one newer request is queued behind the in-flight request for `path`.
    pub fn has_waiting(&self, path: &str) -> bool {
        match self.paths.get(path) {
            None | Some(PathState::Idle) => false,
            Some(PathState::Busy { waiting, .. }) => !waiting.is_empty(),
        }
    }

    /// The [`SendId`] currently in flight for `path`, if any.
    pub fn in_flight_id(&self, path: &str) -> Option<SendId> {
        match self.paths.get(path)? {
            PathState::Idle => None,
            PathState::Busy { in_flight, .. } => Some(in_flight.id),
        }
    }

    /// Returns the authoritative confirmed value for `schema` on `path` when that schema is dirty
    /// in an active send lane, or `visible` when it is not dirty.
    pub fn confirmed_or<'a>(
        &'a self,
        path: &str,
        schema: &str,
        visible: Option<&'a Value>,
    ) -> Option<&'a Value> {
        match self.paths.get(path) {
            Some(PathState::Busy { confirmed_base, .. }) => match confirmed_base.get(schema) {
                Some(base) => base.as_ref(),
                None => visible,
            },
            None | Some(PathState::Idle) => visible,
        }
    }

    /// Returns the value that should stay visible for `schema` on `path` after an uncommitted
    /// gesture is cancelled: the latest queued optimistic write, otherwise the in-flight
    /// optimistic write unless a live fact already superseded it, or `fallback` when no
    /// outstanding write applies.
    pub fn visible_or<'a>(
        &'a self,
        path: &str,
        schema: &str,
        fallback: Option<&'a Value>,
    ) -> Option<&'a Value> {
        let Some(PathState::Busy {
            in_flight,
            waiting,
            confirmed_base,
            observed_during_in_flight,
        }) = self.paths.get(path)
        else {
            return fallback;
        };
        if let Some(optimistic) = latest_waiting_write(waiting, schema) {
            return Some(optimistic);
        }
        if observed_during_in_flight.contains(schema) {
            return match confirmed_base.get(schema) {
                Some(base) => base.as_ref(),
                None => fallback,
            };
        }
        in_flight
            .writes
            .iter()
            .rev()
            .find(|write| write.schema == schema)
            .map(|write| &write.optimistic)
            .or(fallback)
    }

    /// `true` when any device still holds an un-settled optimistic write.
    pub fn has_pending_rollbacks(&self) -> bool {
        self.paths.values().any(|state| match state {
            PathState::Idle => false,
            PathState::Busy {
                in_flight, waiting, ..
            } => !in_flight.writes.is_empty() || waiting.iter().any(|p| !p.writes.is_empty()),
        })
    }

    /// `true` when an in-flight or waiting request on `path` targets or writes `schema`.
    pub fn has_schema(&self, path: &str, schema: &str) -> bool {
        match self.paths.get(path) {
            None | Some(PathState::Idle) => false,
            Some(PathState::Busy {
                in_flight, waiting, ..
            }) => {
                in_flight.touches_schema(schema)
                    || waiting.iter().any(|pending| pending.touches_schema(schema))
            }
        }
    }

    fn mint_id(&mut self) -> SendId {
        self.next_id = self.next_id.saturating_add(1);
        SendId(self.next_id)
    }

    fn apply_path(&mut self, path: String, event: PathEvent) -> Vec<QueueEffect> {
        let current = self.paths.remove(&path).unwrap_or(PathState::Idle);
        let (next, effects) = step_path(current, &path, event);
        match next {
            PathState::Idle => {}
            busy @ PathState::Busy { .. } => {
                self.paths.insert(path, busy);
            }
        }
        effects
    }

    /// Pure, exhaustive transition for one [`QueueEvent`].
    #[must_use]
    pub fn step(&mut self, event: QueueEvent) -> Vec<QueueEffect> {
        match event {
            QueueEvent::Enqueue {
                body,
                writes,
                row_scoped,
            } => {
                let id = self.mint_id();
                let path = body.path.clone();
                self.apply_path(
                    path,
                    PathEvent::Enqueue {
                        pending: PendingSend {
                            id,
                            body,
                            writes,
                            row_scoped,
                        },
                    },
                )
            }
            QueueEvent::Settled { path, id, outcome } => {
                self.apply_path(path, PathEvent::Settled { id, outcome })
            }
            QueueEvent::RollbackInFlight { path, id } => {
                self.apply_path(path, PathEvent::RollbackInFlight { id })
            }
            QueueEvent::FactObserved {
                path,
                schema,
                value,
            } => self.apply_path(path, PathEvent::FactObserved { schema, value }),
            QueueEvent::SessionInvalidated => {
                let mut effects = Vec::new();
                for (path, state) in std::mem::take(&mut self.paths) {
                    match state {
                        PathState::Idle => {}
                        PathState::Busy { confirmed_base, .. } => {
                            for (schema, value) in confirmed_base {
                                effects.push(QueueEffect::RestoreValue {
                                    path: path.clone(),
                                    schema,
                                    value,
                                });
                            }
                        }
                    }
                }
                effects
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::hub_error::HubError;
    use crate::protocol::{Causality, Event, EventKind, Provenance, ThingId};
    use crate::state::{CAS_SETTLE_TICKS, Effect, Msg, SessionState, State, update};

    fn connected() -> State {
        State::default().with_session(SessionState::Connected {
            hub_info: None,
            bus_id: "bus-1".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        })
    }

    fn sent(effects: &[Effect]) -> Vec<(SendId, String, serde_json::Value)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::SendRequest { id, body } => {
                    Some((*id, body.path.clone(), body.payload.clone()))
                }
                _ => None,
            })
            .collect()
    }

    fn ok_answer(send_id: SendId, path: &str, corr: &str) -> Msg {
        Msg::RequestAnswered {
            send_id,
            correlation_id: corr.to_owned(),
            outcome: Box::new(Event {
                id: format!("ev-{corr}"),
                thing_id: ThingId {
                    id: format!("thing-{path}"),
                    generation: 1,
                },
                path: path.to_owned(),
                schema: "switch@1".to_owned(),
                timestamp: "2026-12-01T19:00:00Z".to_owned(),
                payload: json!({ "ok": true }),
                kind: EventKind::Response {
                    correlation_id: corr.to_owned(),
                },
                causality: Causality {
                    trace_id: corr.to_owned(),
                    caused_by: None,
                    hop_count: 1,
                    visited_buses: Vec::new(),
                },
                provenance: Provenance::default(),
                emitter: "/adapters/test".to_owned(),
                idempotency_key: None,
            }),
        }
    }

    fn fail_msg(send_id: SendId, path: &str, message: &str) -> Msg {
        Msg::RequestFailed {
            message: message.to_owned(),
            send: Some((path.to_owned(), send_id)),
            approval_id: None,
        }
    }

    fn fact_msg(id: &str, path: &str, schema: &str, payload: Value) -> Msg {
        Msg::EventReceived(Box::new(Event {
            id: id.to_owned(),
            thing_id: ThingId {
                id: format!("thing-{path}"),
                generation: 1,
            },
            path: path.to_owned(),
            schema: schema.to_owned(),
            timestamp: "2026-12-01T19:00:01Z".to_owned(),
            payload,
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: id.to_owned(),
                caused_by: None,
                hop_count: 1,
                visited_buses: Vec::new(),
            },
            provenance: Provenance::default(),
            emitter: "/adapters/test".to_owned(),
            idempotency_key: None,
        }))
    }

    const LAMP: &str = "/home/kitchen/counter";
    const FAN: &str = "/home/den/fan";

    fn tap(state: &mut State, path: &str, on: bool) -> Vec<Effect> {
        update(
            state,
            Msg::ToggleSwitch {
                path: path.to_owned(),
                on,
            },
        )
    }

    #[test]
    fn quick_taps_of_one_switch_reach_the_hub_one_after_another() {
        let mut s = connected();
        let first = sent(&tap(&mut s, LAMP, false));
        assert_eq!(first.len(), 1);
        assert_eq!((first[0].1.as_str(), &first[0].2), (LAMP, &json!({ "on": false })));
        let id1 = first[0].0;
        // The second tap waits for the hub's answer to the first; another device does not.
        assert!(sent(&tap(&mut s, LAMP, true)).is_empty());
        let fan = sent(&tap(&mut s, FAN, true));
        assert_eq!(fan.len(), 1);
        assert_eq!((fan[0].1.as_str(), &fan[0].2), (FAN, &json!({ "on": true })));

        let next = sent(&update(&mut s, ok_answer(id1, LAMP, "c-1")));
        assert_eq!(next.len(), 1);
        assert_eq!((next[0].1.as_str(), &next[0].2), (LAMP, &json!({ "on": true })));
        let id2 = next[0].0;
        assert_ne!(id1, id2);
        assert!(sent(&update(&mut s, ok_answer(id2, LAMP, "c-2"))).is_empty());
        // Nothing is on its way any more: the next tap goes at once.
        assert_eq!(sent(&tap(&mut s, LAMP, false)).len(), 1);
    }

    #[test]
    fn queued_toggles_both_fail_restores_true_confirmed_base() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

        let id_a = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(sent(&tap(&mut s, LAMP, false)).is_empty());
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));

        // A fails while B is waiting: no error reported yet, B is dispatched.
        let next = sent(&update(&mut s, fail_msg(id_a, LAMP, "a failed")));
        assert_eq!(next.len(), 1);
        let id_b = next[0].0;
        assert!(!s.devices.failures.contains_key(LAMP));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));

        // B also fails: must restore original confirmed base `false`, never A's failed `true`.
        assert!(sent(&update(&mut s, fail_msg(id_b, LAMP, "b failed"))).is_empty());
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
        assert_eq!(s.devices.failures.get(LAMP).map(String::as_str), Some("b failed"));
        assert!(!s.device_sends().is_busy(LAMP));
        assert!(!s.device_sends().has_pending_rollbacks());
    }

    #[test]
    fn queued_toggles_a_fails_b_succeeds_keeps_b() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

        let id_a = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(sent(&tap(&mut s, LAMP, false)).is_empty());

        let id_b = sent(&update(&mut s, fail_msg(id_a, LAMP, "a failed")))[0].0;
        assert!(sent(&update(&mut s, ok_answer(id_b, LAMP, "c-b"))).is_empty());
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
        assert!(!s.devices.failures.contains_key(LAMP));
        assert!(!s.device_sends().is_busy(LAMP));
    }

    #[test]
    fn queued_toggles_a_succeeds_b_fails_restores_a_confirmed_value() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

        let id_a = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(sent(&tap(&mut s, LAMP, false)).is_empty());

        // A succeeds (even before a Fact arrives): confirmed_base advances to `true`.
        let id_b = sent(&update(&mut s, ok_answer(id_a, LAMP, "c-a")))[0].0;
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));

        // B fails: restores A's confirmed `true`, not the original `false`.
        assert!(sent(&update(&mut s, fail_msg(id_b, LAMP, "b failed"))).is_empty());
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert_eq!(s.devices.failures.get(LAMP).map(String::as_str), Some("b failed"));
        assert!(!s.device_sends().is_busy(LAMP));
    }

    #[test]
    fn stale_or_duplicate_reply_cannot_settle_newer_request() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

        let id_a = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(sent(&tap(&mut s, LAMP, false)).is_empty());
        let id_b = sent(&update(&mut s, ok_answer(id_a, LAMP, "c-a")))[0].0;

        // Duplicate failure/refusal/answer for A is ignored while B is in flight.
        assert!(update(&mut s, fail_msg(id_a, LAMP, "stale")).is_empty());
        assert!(
            update(
                &mut s,
                Msg::RequestRefused {
                    path: LAMP.to_owned(),
                    send_id: Some(id_a),
                    message: "stale refusal".to_owned(),
                },
            )
            .is_empty()
        );
        assert!(update(&mut s, ok_answer(id_a, LAMP, "c-a-dup")).is_empty());
        assert_eq!(s.device_sends().in_flight_id(LAMP), Some(id_b));
        assert!(!s.devices.failures.contains_key(LAMP));
        assert_eq!(s.last_error, None);
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));

        // Real answer for B settles cleanly.
        assert!(update(&mut s, ok_answer(id_b, LAMP, "c-b")).is_empty());
        assert!(!s.device_sends().is_busy(LAMP));
    }

    #[test]
    fn intervening_live_fact_updates_confirmed_base_before_failure() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

        let id_a = sent(&tap(&mut s, LAMP, true))[0].0;
        let _ = update(&mut s, fact_msg("ev-fact", LAMP, "switch@1", json!({ "on": true })));
        let _ = update(&mut s, fail_msg(id_a, LAMP, "timeout"));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
    }

    #[test]
    fn reconnect_clears_queue_and_keeps_send_id_monotonic() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let id_old = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(sent(&tap(&mut s, LAMP, false)).is_empty());
        assert!(s.device_sends().has_waiting(LAMP));

        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert!(!s.device_sends().is_busy(LAMP));
        assert!(!s.device_sends().has_pending_rollbacks());

        let mut snap = crate::empty_snapshot();
        snap.health.bus_id = "bus-1".to_owned();
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(snap)));
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

        let id_new = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(id_new > id_old);
        // Even an unwrapped stale reply with the old SendId cannot touch the new request.
        assert!(update(&mut s, fail_msg(id_old, LAMP, "from before reconnect")).is_empty());
        assert_eq!(s.device_sends().in_flight_id(LAMP), Some(id_new));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
    }

    #[test]
    fn home_step_ignores_off_range_and_missing_targets() {
        let path = "/home/living/thermostat".to_owned();
        let key = (path.clone(), "thermostat@1".to_owned());
        for report in [
            json!({"mode": "off", "target_celsius": 20.0}),
            json!({"target_mode": 0, "target_temp": 20.0}),
            json!({"mode": "auto", "heat_celsius": 18.0, "cool_celsius": 24.0}),
            json!({"mode": "heat", "heat_celsius": 18.0, "cool_celsius": 24.0}),
            json!({"mode": "heat", "current_celsius": 19.0}),
        ] {
            let mut s = connected();
            s.values.insert(key.clone(), report.clone());
            let effects = update(&mut s, Msg::StepThermostat { path: path.clone(), delta_c: 0.5 });
            assert!(effects.is_empty(), "{report}: {effects:?}");
            assert_eq!(s.values[&key], report);
        }
    }

    #[test]
    fn quick_thermostat_steps_arrive_in_the_order_they_were_pressed() {
        const PATH: &str = "/home/living/thermostat";
        let mut s = connected();
        s.values.insert((PATH.into(), "thermostat@1".into()), json!({"mode": "heat", "target_celsius": 21.0}));
        s.devices.unit = crate::devices::format::TempUnit::Celsius;
        let mut sends = Vec::new();
        for _ in 0..3 {
            sends.extend(sent(&update(&mut s, Msg::StepThermostat { path: PATH.to_owned(), delta_c: 0.5 })));
        }
        assert_eq!(sends.len(), 1);
        for idx in 0..3 {
            let id = sends[idx].0;
            sends.extend(sent(&update(&mut s, ok_answer(id, PATH, &format!("c-{idx}")))));
        }
        let targets: Vec<f64> = sends.iter().map(|(_, _, p)| p["target_celsius"].as_f64().unwrap()).collect();
        assert_eq!(targets, vec![21.5, 22.0, 22.5]);
    }

    fn rejection_event(id: &str, path: &str, corr: &str) -> Event {
        Event {
            id: id.to_owned(),
            thing_id: ThingId {
                id: format!("thing-{path}"),
                generation: 1,
            },
            path: path.to_owned(),
            schema: "request.rejected@1".to_owned(),
            timestamp: "2026-12-01T19:00:02Z".to_owned(),
            payload: json!({}),
            kind: EventKind::Rejection {
                correlation_id: corr.to_owned(),
                reason: json!("not permitted"),
            },
            causality: Causality {
                trace_id: corr.to_owned(),
                caused_by: None,
                hop_count: 1,
                visited_buses: Vec::new(),
            },
            provenance: Provenance::default(),
            emitter: "/system/bus".to_owned(),
            idempotency_key: None,
        }
    }

    #[test]
    fn uncorrelated_sse_errors_do_not_roll_back_toggle_switch() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let id = sent(&tap(&mut s, LAMP, true))[0].0;
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));

        // Another client's rejection and adapter error on the same path must not drain our write.
        let _ = update(&mut s, Msg::EventReceived(Box::new(rejection_event("ev-other-rej", LAMP, "corr-other"))));
        let mut other_err = rejection_event("ev-other-err", LAMP, "corr-other-2");
        other_err.schema = "adapter.error@1".to_owned();
        other_err.payload = json!({ "ok": false, "code": "device_unreachable", "message": "busy" });
        other_err.kind = EventKind::Response { correlation_id: "corr-other-2".to_owned() };
        let _ = update(&mut s, Msg::EventReceived(Box::new(other_err)));

        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert_eq!(s.last_error, None);
        assert!(s.device_sends().has_pending_rollbacks());

        // Our own successful HTTP reply keeps the optimistic value.
        let _ = update(&mut s, ok_answer(id, LAMP, "corr-mine"));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert!(!s.device_sends().is_busy(LAMP));

        // When our own rejection races ahead on SSE, the subsequent HTTP reply still rolls back
        // and surfaces the error banner.
        let id2 = sent(&tap(&mut s, LAMP, false))[0].0;
        let own_rej = rejection_event("ev-own-rej", LAMP, "corr-mine-2");
        let _ = update(&mut s, Msg::EventReceived(Box::new(own_rej.clone())));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
        let _ = update(
            &mut s,
            Msg::RequestAnswered {
                send_id: id2,
                correlation_id: "corr-mine-2".to_owned(),
                outcome: Box::new(own_rej),
            },
        );
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert!(s.last_error.is_some());
        assert!(!s.device_sends().is_busy(LAMP));
    }

    fn grant_ask_msg(ev_id: &str, approval_id: &str, path: &str, schema: &str, corr: &str) -> Msg {
        fact_msg(
            ev_id,
            path,
            "grant.ask@1",
            json!({
                "approval_id": approval_id,
                "correlation_id": corr,
                "payload_hash": "h",
                "expires_at": "2026-12-01T19:05:00Z",
                "principal": "/principals/root",
                "thing_id": { "id": format!("thing-{path}"), "generation": 1 },
                "path": path,
                "schema": schema,
                "request_event_id": format!("ev-req-{approval_id}"),
                "reason": "needs approval"
            }),
        )
    }

    #[test]
    fn shared_principal_grant_ask_and_sse_rejection_do_not_drain_in_flight_write() {
        let mut s = connected();
        s.approvals.clear();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let id = sent(&tap(&mut s, LAMP, true))[0].0;

        // Another client sharing `/principals/root` triggers `grant.ask@1` and gets rejected on
        // the same path. The approval card still appears, but `(principal, path)` cannot prove
        // ownership of our in-flight send, so our optimistic write must remain intact.
        let _ = update(&mut s, grant_ask_msg("ev-ask-other", "ap-other", LAMP, "switch@1", "corr-other-ask"));
        assert_eq!(s.approvals.len(), 1);
        assert!(s.approvals[0].asked_by_me);

        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(rejection_event("ev-other-denied", LAMP, "corr-other-ask"))),
        );
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert_eq!(s.last_error, None);
        assert!(s.device_sends().has_pending_rollbacks());
        assert_eq!(s.device_sends().in_flight_id(LAMP), Some(id));

        // Our own successful HTTP reply keeps the optimistic write and settles cleanly.
        let _ = update(&mut s, ok_answer(id, LAMP, "corr-mine"));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert!(!s.device_sends().is_busy(LAMP));
        assert!(!s.device_sends().has_pending_rollbacks());

        // When our own request is the one held and denied, rollback happens once our own HTTP
        // reply returns the matching `send_id` and `correlation_id`.
        let id2 = sent(&tap(&mut s, LAMP, false))[0].0;
        let _ = update(&mut s, grant_ask_msg("ev-ask-mine", "ap-mine", LAMP, "switch@1", "corr-mine-ask"));
        let own_denied = rejection_event("ev-mine-denied", LAMP, "corr-mine-ask");
        let _ = update(&mut s, Msg::EventReceived(Box::new(own_denied.clone())));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
        let _ = update(
            &mut s,
            Msg::RequestAnswered {
                send_id: id2,
                correlation_id: "corr-mine-ask".to_owned(),
                outcome: Box::new(own_denied),
            },
        );
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert!(s.last_error.is_some());
        assert!(!s.device_sends().is_busy(LAMP));
    }

    #[test]
    fn shared_principal_grant_ask_does_not_poison_pending_device_row() {
        const THERM: &str = "/home/living/thermostat";
        let mut s = connected();
        s.values.insert((THERM.into(), "thermostat@1".into()), json!({ "mode": "heat", "target_celsius": 21.0 }));
        s.devices.unit = crate::devices::format::TempUnit::Celsius;
        let id = sent(&update(&mut s, Msg::StepThermostat { path: THERM.to_owned(), delta_c: 0.5 }))[0].0;
        let optimistic = s.latest_value(THERM, "thermostat@1").cloned();
        assert_eq!(optimistic.as_ref().and_then(|v| v["target_celsius"].as_f64()), Some(21.5));

        let _ = update(&mut s, grant_ask_msg("ev-ask-therm", "ap-therm", THERM, "thermostat@1", "corr-other-therm"));
        assert_eq!(s.devices.pending_label(THERM).as_deref(), Some("Waiting for approval"));
        assert_eq!(s.devices.pending.get(THERM).and_then(|p| p.correlation_id.as_deref()), None);

        let _ = update(
            &mut s,
            Msg::EventReceived(Box::new(rejection_event("ev-therm-denied", THERM, "corr-other-therm"))),
        );
        assert_eq!(s.latest_value(THERM, "thermostat@1"), optimistic.as_ref());
        assert!(s.devices.pending.contains_key(THERM));
        assert!(!s.devices.failures.contains_key(THERM));
        assert_eq!(s.last_error, None);

        let _ = update(&mut s, ok_answer(id, THERM, "corr-mine-therm"));
        assert_eq!(s.latest_value(THERM, "thermostat@1"), optimistic.as_ref());
        assert!(!s.devices.pending.contains_key(THERM));
        assert!(!s.devices.failures.contains_key(THERM));
        assert!(!s.device_sends().is_busy(THERM));
    }

    #[test]
    fn live_fact_during_in_flight_is_not_overwritten_by_older_ack() {
        // Queue A=on, B=off; observe authoritative off while A is in flight; A succeeds; B fails.
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let id_a = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(sent(&tap(&mut s, LAMP, false)).is_empty());

        let _ = update(&mut s, fact_msg("ev-off", LAMP, "switch@1", json!({ "on": false })));
        let id_b = sent(&update(&mut s, ok_answer(id_a, LAMP, "c-a")))[0].0;
        assert!(sent(&update(&mut s, fail_msg(id_b, LAMP, "b failed"))).is_empty());
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
    }

    #[test]
    fn intervening_on_fact_does_not_clobber_queued_off_when_both_succeed() {
        // Queue A=on, B=off; observe authoritative on while A is in flight; both succeed -> off.
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let id_a = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(sent(&tap(&mut s, LAMP, false)).is_empty());

        let _ = update(&mut s, fact_msg("ev-on", LAMP, "switch@1", json!({ "on": true })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));

        let id_b = sent(&update(&mut s, ok_answer(id_a, LAMP, "c-a")))[0].0;
        assert!(sent(&update(&mut s, ok_answer(id_b, LAMP, "c-b"))).is_empty());
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
        assert!(!s.device_sends().is_busy(LAMP));

        // Same interleaving when B fails must restore the observed authoritative `on`.
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let id_a = sent(&tap(&mut s, LAMP, true))[0].0;
        assert!(sent(&tap(&mut s, LAMP, false)).is_empty());
        let _ = update(&mut s, fact_msg("ev-on-2", LAMP, "switch@1", json!({ "on": true })));
        let id_b = sent(&update(&mut s, ok_answer(id_a, LAMP, "c-a")))[0].0;
        assert!(sent(&update(&mut s, fail_msg(id_b, LAMP, "b failed"))).is_empty());
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
    }

    #[test]
    fn disconnect_restores_unconfirmed_optimistic_values_to_confirmed_base() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        s.values.remove(&(FAN.into(), "switch@1".into()));

        let _ = tap(&mut s, LAMP, true);
        let _ = tap(&mut s, FAN, true);
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert_eq!(s.latest_value(FAN, "switch@1"), Some(&json!({ "on": true })));

        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
        assert_eq!(s.latest_value(FAN, "switch@1"), None);
        assert!(!s.device_sends().is_busy(LAMP));
        assert!(!s.device_sends().is_busy(FAN));
        assert!(!s.device_sends().has_pending_rollbacks());

        // A fresh SnapshotLoaded replaces cached values instead of keeping restored entries.
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let _ = tap(&mut s, LAMP, true);
        let mut snap = crate::empty_snapshot();
        snap.health.bus_id = "bus-1".to_owned();
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(snap)));
        assert!(s.values.is_empty());
        assert!(!s.device_sends().has_pending_rollbacks());
    }

    #[test]
    fn dimmer_drag_during_in_flight_send_restores_confirmed_value_after_failure_and_disconnect() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "brightness@1".into()), json!({ "level": 0.2 }));
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

        // Commit A (0.2 -> 0.8), start uncommitted drag B (0.5), A fails, then disconnect.
        let id_a = sent(&update(
            &mut s,
            Msg::SetDimmer { path: LAMP.to_owned(), level: 0.8, commit: true },
        ))[0].0;
        assert!(sent(&update(
            &mut s,
            Msg::SetDimmer { path: LAMP.to_owned(), level: 0.5, commit: false },
        )).is_empty());
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.5 })));

        let _ = update(&mut s, fail_msg(id_a, LAMP, "timeout"));
        assert!(!s.device_sends().is_busy(LAMP));
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.2 })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));

        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.2 })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
        assert!(s.drag_origin.is_empty());

        // Same sequence when `brightness@1` had no prior confirmed value: disconnect removes it.
        let mut s = connected();
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let id_a = sent(&update(
            &mut s,
            Msg::SetDimmer { path: LAMP.to_owned(), level: 0.8, commit: true },
        ))[0].0;
        let _ = update(&mut s, Msg::SetDimmer { path: LAMP.to_owned(), level: 0.5, commit: false });
        let _ = update(&mut s, fail_msg(id_a, LAMP, "timeout"));
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert_eq!(s.latest_value(LAMP, "brightness@1"), None);
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));
        assert!(s.drag_origin.is_empty());
    }

    #[test]
    fn dimmer_drag_during_in_flight_send_restores_accepted_value_after_success_and_disconnect() {
        let mut s = connected();
        s.values.insert((LAMP.into(), "brightness@1".into()), json!({ "level": 0.2 }));
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

        // Commit A (0.2 -> 0.8), start uncommitted drag B (0.5), A succeeds, then disconnect.
        let id_a = sent(&update(
            &mut s,
            Msg::SetDimmer { path: LAMP.to_owned(), level: 0.8, commit: true },
        ))[0].0;
        assert!(sent(&update(
            &mut s,
            Msg::SetDimmer { path: LAMP.to_owned(), level: 0.5, commit: false },
        )).is_empty());

        assert!(update(&mut s, ok_answer(id_a, LAMP, "c-a")).is_empty());
        assert!(!s.device_sends().is_busy(LAMP));
        // Active drag B is not bounced when A's ack arrives.
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.5 })));

        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.8 })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        assert!(s.drag_origin.is_empty());
    }

    #[test]
    fn expired_or_cancelled_dimmer_drag_reveals_outstanding_optimistic_write() {
        let start_and_expire = || {
            let mut s = connected();
            s.values.insert((LAMP.into(), "brightness@1".into()), json!({ "level": 0.2 }));
            s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));

            // Commit A (0.2 -> 0.8), start uncommitted drag B (0.5), then let B's hold expire.
            let id_a = sent(&update(
                &mut s,
                Msg::SetDimmer { path: LAMP.to_owned(), level: 0.8, commit: true },
            ))[0].0;
            assert!(sent(&update(
                &mut s,
                Msg::SetDimmer { path: LAMP.to_owned(), level: 0.5, commit: false },
            )).is_empty());
            for _ in 0..=CAS_SETTLE_TICKS {
                let _ = update(&mut s, Msg::DismissError);
            }
            assert!(s.drag_origin.is_empty());
            assert!(s.device_sends().is_busy(LAMP));
            assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.8 })));
            assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
            (s, id_a)
        };

        // Expiration before A succeeds: UI stays at 0.8 across acceptance and later disconnect.
        let (mut s, id_a) = start_and_expire();
        assert!(update(&mut s, ok_answer(id_a, LAMP, "c-a")).is_empty());
        assert!(!s.device_sends().is_busy(LAMP));
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.8 })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.8 })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));

        // Expiration before A fails: A's rollback restores the confirmed 0.2 base.
        let (mut s, id_a) = start_and_expire();
        let _ = update(&mut s, fail_msg(id_a, LAMP, "timeout"));
        assert!(!s.device_sends().is_busy(LAMP));
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.2 })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));

        // Expiration before disconnect while A is still in flight: disconnect restores 0.2.
        let (mut s, _id_a) = start_and_expire();
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert!(!s.device_sends().is_busy(LAMP));
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.2 })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": false })));

        // Explicit cancel with a newer queued write C (0.4) reveals C, while a live fact
        // observed during an un-queued in-flight write takes precedence over that write.
        let mut s = connected();
        s.values.insert((LAMP.into(), "brightness@1".into()), json!({ "level": 0.2 }));
        s.values.insert((LAMP.into(), "switch@1".into()), json!({ "on": false }));
        let _id_a = sent(&update(
            &mut s,
            Msg::SetDimmer { path: LAMP.to_owned(), level: 0.8, commit: true },
        ))[0].0;
        let _ = update(&mut s, Msg::SetDimmer { path: LAMP.to_owned(), level: 0.4, commit: true });
        let _ = update(&mut s, Msg::SetDimmer { path: LAMP.to_owned(), level: 0.5, commit: false });
        let _ = update(&mut s, Msg::CancelDimmerDrag { path: LAMP.to_owned() });
        assert!(s.drag_origin.is_empty());
        assert_eq!(s.latest_value(LAMP, "brightness@1"), Some(&json!({ "level": 0.4 })));
        assert_eq!(s.latest_value(LAMP, "switch@1"), Some(&json!({ "on": true })));

        let mut queues = DeviceSendQueues::default();
        let _ = queues.step(QueueEvent::Enqueue {
            body: SubmitRequestBody {
                path: LAMP.to_owned(),
                schema: "brightness@1".to_owned(),
                payload: json!({ "level": 0.8 }),
                deadline_ms: 1000,
                caused_by: None,
            },
            writes: vec![OptimisticWrite {
                schema: "brightness@1".to_owned(),
                previous_visible: Some(json!({ "level": 0.2 })),
                optimistic: json!({ "level": 0.8 }),
            }],
            row_scoped: true,
        });
        let _ = queues.step(QueueEvent::FactObserved {
            path: LAMP.to_owned(),
            schema: "brightness@1".to_owned(),
            value: json!({ "level": 0.6 }),
        });
        let fallback = json!({ "level": 0.2 });
        assert_eq!(
            queues.visible_or(LAMP, "brightness@1", Some(&fallback)),
            Some(&json!({ "level": 0.6 }))
        );
    }
}
