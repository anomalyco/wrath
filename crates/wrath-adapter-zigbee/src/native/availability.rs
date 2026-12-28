//! Sealed per-device availability state machine for [`super::project::NativeProjector`].
//!
//! Pure functional core: holds no locks, reads no clock, and performs no I/O.
//! Transitions are edge-triggered so repeated `NetworkDown`, `NetworkUp`, or live
//! traffic events never churn duplicate `availability@1` deltas.

use serde_json::json;
use wrath_adapter_sdk::pure::{SchemaTag, ThingDelta};

use crate::codec::{availability_key, AVAILABILITY_SCHEMA_TAG};

use super::project::{ProjectedOutput, ProjectedThing};

/// Wire status published on `availability@1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AvailabilityStatus {
    Up,
    Down,
}

impl AvailabilityStatus {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }

    pub(super) fn from_payload(payload: &serde_json::Value) -> Option<Self> {
        match payload.get("status").and_then(serde_json::Value::as_str) {
            Some("up") => Some(Self::Up),
            Some("down") => Some(Self::Down),
            Some(_) | None => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Newly inserted; no availability delta has been produced yet.
    Unreported,
    /// Known reachable (`"up"` produced).
    Online,
    /// Marked `"down"` solely because the coordinator reported `NetworkDown`;
    /// restored on `NetworkUp`, re-announcement, or live device traffic.
    SuspendedByNetwork,
    /// The most recently produced status delta was rejected by the hub, so the
    /// next liveness or network event must re-emit instead of deduplicating.
    PendingRetry,
    /// Terminal state after `DeviceLeft`.
    Removed,
}

/// Inputs that drive [`DeviceAvailability`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AvailabilityEvent {
    /// `DeviceJoined`, `DeviceAnnounced`, or `DeviceInterviewed`.
    Announced,
    /// Live traffic from the device (`AttributeReport`, non-empty `ReadAttributesResponse`,
    /// or `ZclReceived`).
    Heard,
    /// `CoordinatorEvent::NetworkDown`.
    NetworkDown,
    /// `CoordinatorEvent::NetworkUp`.
    NetworkUp,
    /// `CoordinatorEvent::DeviceLeft`.
    Left,
    /// Publishing the given `availability@1` status failed in the host shell.
    PublishFailed(AvailabilityStatus),
}

/// Delta effect requested by [`DeviceAvailability::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AvailabilityEffect {
    None,
    Emit(AvailabilityStatus),
    EmitDownAndRemove,
    RemoveOnly,
}

/// Sealed per-device availability tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DeviceAvailability {
    state: State,
}

impl Default for DeviceAvailability {
    fn default() -> Self {
        Self {
            state: State::Unreported,
        }
    }
}

impl DeviceAvailability {
    /// Current published status, or `None` before first report or after removal.
    #[cfg(test)]
    #[must_use]
    pub(super) const fn status(self) -> Option<AvailabilityStatus> {
        match self.state {
            State::Unreported | State::PendingRetry | State::Removed => None,
            State::Online => Some(AvailabilityStatus::Up),
            State::SuspendedByNetwork => Some(AvailabilityStatus::Down),
        }
    }

    /// Pure, exhaustive transition; emits only on state edges or after a failed publication.
    #[must_use]
    pub(super) fn step(&mut self, event: AvailabilityEvent) -> AvailabilityEffect {
        let (next, effect) = match (self.state, event) {
            (State::Unreported, AvailabilityEvent::Announced | AvailabilityEvent::Heard) => {
                (State::Online, AvailabilityEffect::Emit(AvailabilityStatus::Up))
            }
            (State::Unreported, AvailabilityEvent::NetworkDown) => (
                State::SuspendedByNetwork,
                AvailabilityEffect::Emit(AvailabilityStatus::Down),
            ),
            (
                State::Unreported,
                AvailabilityEvent::NetworkUp
                | AvailabilityEvent::PublishFailed(
                    AvailabilityStatus::Up | AvailabilityStatus::Down,
                ),
            ) => (State::Unreported, AvailabilityEffect::None),
            (State::Unreported, AvailabilityEvent::Left) => {
                (State::Removed, AvailabilityEffect::EmitDownAndRemove)
            }

            (
                State::Online,
                AvailabilityEvent::Announced
                | AvailabilityEvent::Heard
                | AvailabilityEvent::NetworkUp
                | AvailabilityEvent::PublishFailed(AvailabilityStatus::Down),
            ) => (State::Online, AvailabilityEffect::None),
            (State::Online, AvailabilityEvent::NetworkDown) => (
                State::SuspendedByNetwork,
                AvailabilityEffect::Emit(AvailabilityStatus::Down),
            ),
            (State::Online, AvailabilityEvent::Left) => {
                (State::Removed, AvailabilityEffect::EmitDownAndRemove)
            }
            (State::Online, AvailabilityEvent::PublishFailed(AvailabilityStatus::Up)) => {
                (State::PendingRetry, AvailabilityEffect::None)
            }

            (
                State::SuspendedByNetwork,
                AvailabilityEvent::NetworkUp
                | AvailabilityEvent::Announced
                | AvailabilityEvent::Heard,
            ) => (State::Online, AvailabilityEffect::Emit(AvailabilityStatus::Up)),
            (
                State::SuspendedByNetwork,
                AvailabilityEvent::NetworkDown
                | AvailabilityEvent::PublishFailed(AvailabilityStatus::Up),
            ) => (State::SuspendedByNetwork, AvailabilityEffect::None),
            (State::SuspendedByNetwork, AvailabilityEvent::Left) => {
                (State::Removed, AvailabilityEffect::RemoveOnly)
            }
            (
                State::SuspendedByNetwork,
                AvailabilityEvent::PublishFailed(AvailabilityStatus::Down),
            ) => (State::PendingRetry, AvailabilityEffect::None),

            (
                State::PendingRetry,
                AvailabilityEvent::Announced
                | AvailabilityEvent::Heard
                | AvailabilityEvent::NetworkUp,
            ) => (State::Online, AvailabilityEffect::Emit(AvailabilityStatus::Up)),
            (State::PendingRetry, AvailabilityEvent::NetworkDown) => (
                State::SuspendedByNetwork,
                AvailabilityEffect::Emit(AvailabilityStatus::Down),
            ),
            (State::PendingRetry, AvailabilityEvent::Left) => {
                (State::Removed, AvailabilityEffect::EmitDownAndRemove)
            }
            (
                State::PendingRetry,
                AvailabilityEvent::PublishFailed(
                    AvailabilityStatus::Up | AvailabilityStatus::Down,
                ),
            ) => (State::PendingRetry, AvailabilityEffect::None),

            // Terminal: a re-join allocates a fresh `TrackedDevice` and tracker.
            (
                State::Removed,
                AvailabilityEvent::Announced
                | AvailabilityEvent::Heard
                | AvailabilityEvent::NetworkDown
                | AvailabilityEvent::NetworkUp
                | AvailabilityEvent::Left
                | AvailabilityEvent::PublishFailed(
                    AvailabilityStatus::Up | AvailabilityStatus::Down,
                ),
            ) => (State::Removed, AvailabilityEffect::None),
        };
        self.state = next;
        effect
    }
}

/// Applies one [`AvailabilityEffect`] for `slug` into `out`.
pub(super) fn apply_availability(
    slug: &str,
    effect: AvailabilityEffect,
    out: &mut ProjectedOutput,
) {
    match effect {
        AvailabilityEffect::None => {}
        AvailabilityEffect::Emit(status) => push_availability(slug, status.as_str(), out),
        AvailabilityEffect::EmitDownAndRemove => {
            push_availability(slug, AvailabilityStatus::Down.as_str(), out);
            if let Ok(key) = availability_key(slug) {
                out.deltas.push(ThingDelta::Remove { key });
            }
        }
        AvailabilityEffect::RemoveOnly => {
            if let Ok(key) = availability_key(slug) {
                out.deltas.push(ThingDelta::Remove { key });
            }
        }
    }
}

fn push_availability(slug: &str, status: &str, out: &mut ProjectedOutput) {
    let Ok(key) = availability_key(slug) else {
        return;
    };
    let Ok(schema) = SchemaTag::new(AVAILABILITY_SCHEMA_TAG) else {
        return;
    };
    out.mounts.push(ProjectedThing {
        key: key.clone(),
        schema: schema.clone(),
        commandable: false,
        identifiable: false,
        critical: false,
    });
    out.deltas.push(ThingDelta::Upsert {
        key,
        schemas: vec![schema],
        state: json!({ "status": status }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_EVENTS: [AvailabilityEvent; 7] = [
        AvailabilityEvent::Announced,
        AvailabilityEvent::Heard,
        AvailabilityEvent::NetworkDown,
        AvailabilityEvent::NetworkUp,
        AvailabilityEvent::Left,
        AvailabilityEvent::PublishFailed(AvailabilityStatus::Up),
        AvailabilityEvent::PublishFailed(AvailabilityStatus::Down),
    ];

    #[test]
    fn unreported_transitions_are_exact() {
        let mut a = DeviceAvailability::default();
        assert_eq!(a.status(), None);
        assert_eq!(a.step(AvailabilityEvent::NetworkUp), AvailabilityEffect::None);
        assert_eq!(a.status(), None);
        assert_eq!(
            a.step(AvailabilityEvent::Announced),
            AvailabilityEffect::Emit(AvailabilityStatus::Up)
        );
        assert_eq!(a.status(), Some(AvailabilityStatus::Up));

        let mut heard = DeviceAvailability::default();
        assert_eq!(
            heard.step(AvailabilityEvent::Heard),
            AvailabilityEffect::Emit(AvailabilityStatus::Up)
        );
        assert_eq!(heard.status(), Some(AvailabilityStatus::Up));

        let mut down = DeviceAvailability::default();
        assert_eq!(
            down.step(AvailabilityEvent::NetworkDown),
            AvailabilityEffect::Emit(AvailabilityStatus::Down)
        );
        assert_eq!(down.status(), Some(AvailabilityStatus::Down));

        let mut left = DeviceAvailability::default();
        assert_eq!(
            left.step(AvailabilityEvent::Left),
            AvailabilityEffect::EmitDownAndRemove
        );
        assert_eq!(left.status(), None);
    }

    #[test]
    fn online_deduplicates_up_and_suspends_on_network_down() {
        let mut a = DeviceAvailability::default();
        let _ = a.step(AvailabilityEvent::Announced);
        for ev in [
            AvailabilityEvent::Announced,
            AvailabilityEvent::Heard,
            AvailabilityEvent::NetworkUp,
        ] {
            assert_eq!(a.step(ev), AvailabilityEffect::None);
            assert_eq!(a.status(), Some(AvailabilityStatus::Up));
        }

        assert_eq!(
            a.step(AvailabilityEvent::NetworkDown),
            AvailabilityEffect::Emit(AvailabilityStatus::Down)
        );
        assert_eq!(a.status(), Some(AvailabilityStatus::Down));
        // Duplicate NetworkDown does not churn.
        assert_eq!(
            a.step(AvailabilityEvent::NetworkDown),
            AvailabilityEffect::None
        );

        let mut leaving = DeviceAvailability::default();
        let _ = leaving.step(AvailabilityEvent::Announced);
        assert_eq!(
            leaving.step(AvailabilityEvent::Left),
            AvailabilityEffect::EmitDownAndRemove
        );
        assert_eq!(leaving.status(), None);
    }

    #[test]
    fn suspended_restores_on_network_up_announce_or_heard_and_removes_without_dup_down() {
        for recovery in [
            AvailabilityEvent::NetworkUp,
            AvailabilityEvent::Announced,
            AvailabilityEvent::Heard,
        ] {
            let mut a = DeviceAvailability::default();
            let _ = a.step(AvailabilityEvent::Announced);
            let _ = a.step(AvailabilityEvent::NetworkDown);
            assert_eq!(
                a.step(recovery),
                AvailabilityEffect::Emit(AvailabilityStatus::Up)
            );
            assert_eq!(a.status(), Some(AvailabilityStatus::Up));
        }

        let mut leaving = DeviceAvailability::default();
        let _ = leaving.step(AvailabilityEvent::Announced);
        let _ = leaving.step(AvailabilityEvent::NetworkDown);
        assert_eq!(
            leaving.step(AvailabilityEvent::Left),
            AvailabilityEffect::RemoveOnly
        );
        assert_eq!(leaving.status(), None);
    }

    #[test]
    fn failed_publish_retains_retry_until_next_event_and_ignores_mismatched_status() {
        // Rejected recovery from SuspendedByNetwork retries on every recovery event.
        for retry_ev in [
            AvailabilityEvent::Announced,
            AvailabilityEvent::Heard,
            AvailabilityEvent::NetworkUp,
        ] {
            let mut a = DeviceAvailability::default();
            let _ = a.step(AvailabilityEvent::Announced);
            let _ = a.step(AvailabilityEvent::NetworkDown);
            assert_eq!(
                a.step(AvailabilityEvent::NetworkUp),
                AvailabilityEffect::Emit(AvailabilityStatus::Up)
            );
            assert_eq!(
                a.step(AvailabilityEvent::PublishFailed(AvailabilityStatus::Up)),
                AvailabilityEffect::None
            );
            assert_eq!(a.status(), None);
            // Duplicate failure keeps retry pending.
            assert_eq!(
                a.step(AvailabilityEvent::PublishFailed(AvailabilityStatus::Up)),
                AvailabilityEffect::None
            );
            assert_eq!(a.step(retry_ev), AvailabilityEffect::Emit(AvailabilityStatus::Up));
            assert_eq!(a.status(), Some(AvailabilityStatus::Up));
            // Once accepted, further traffic does not churn.
            assert_eq!(a.step(AvailabilityEvent::Heard), AvailabilityEffect::None);
        }

        // Rejected initial `up` retries on live traffic.
        let mut initial = DeviceAvailability::default();
        assert_eq!(
            initial.step(AvailabilityEvent::PublishFailed(AvailabilityStatus::Up)),
            AvailabilityEffect::None
        );
        assert_eq!(initial.step(AvailabilityEvent::NetworkUp), AvailabilityEffect::None);
        assert_eq!(
            initial.step(AvailabilityEvent::Announced),
            AvailabilityEffect::Emit(AvailabilityStatus::Up)
        );
        let _ = initial.step(AvailabilityEvent::PublishFailed(AvailabilityStatus::Up));
        assert_eq!(
            initial.step(AvailabilityEvent::Heard),
            AvailabilityEffect::Emit(AvailabilityStatus::Up)
        );

        // Rejected `down` retries on NetworkDown and emits `down` before removal on Left.
        let mut down_retry = DeviceAvailability::default();
        let _ = down_retry.step(AvailabilityEvent::Announced);
        let _ = down_retry.step(AvailabilityEvent::NetworkDown);
        assert_eq!(
            down_retry.step(AvailabilityEvent::PublishFailed(AvailabilityStatus::Down)),
            AvailabilityEffect::None
        );
        assert_eq!(down_retry.status(), None);
        assert_eq!(
            down_retry.step(AvailabilityEvent::NetworkDown),
            AvailabilityEffect::Emit(AvailabilityStatus::Down)
        );
        let _ = down_retry.step(AvailabilityEvent::PublishFailed(AvailabilityStatus::Down));
        assert_eq!(
            down_retry.step(AvailabilityEvent::Left),
            AvailabilityEffect::EmitDownAndRemove
        );

        // Mismatched failure notifications do not disturb the current status.
        let mut online = DeviceAvailability::default();
        let _ = online.step(AvailabilityEvent::Announced);
        assert_eq!(
            online.step(AvailabilityEvent::PublishFailed(AvailabilityStatus::Down)),
            AvailabilityEffect::None
        );
        assert_eq!(online.status(), Some(AvailabilityStatus::Up));
        assert_eq!(online.step(AvailabilityEvent::Heard), AvailabilityEffect::None);

        let mut suspended = DeviceAvailability::default();
        let _ = suspended.step(AvailabilityEvent::Announced);
        let _ = suspended.step(AvailabilityEvent::NetworkDown);
        assert_eq!(
            suspended.step(AvailabilityEvent::PublishFailed(AvailabilityStatus::Up)),
            AvailabilityEffect::None
        );
        assert_eq!(suspended.status(), Some(AvailabilityStatus::Down));
        assert_eq!(
            suspended.step(AvailabilityEvent::Left),
            AvailabilityEffect::RemoveOnly
        );
    }

    #[test]
    fn removed_is_terminal_for_every_event() {
        let mut a = DeviceAvailability::default();
        let _ = a.step(AvailabilityEvent::Announced);
        let _ = a.step(AvailabilityEvent::Left);
        for ev in ALL_EVENTS {
            assert_eq!(a.step(ev), AvailabilityEffect::None);
            assert_eq!(a.status(), None);
        }
    }
}
