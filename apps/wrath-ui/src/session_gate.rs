//! Sealed, pure session epoch and lifecycle transition gate.
//!
//! Every transition that advances the session epoch emits an explicit [`Invalidation`] so no
//! caller can bump the generation without cancelling or clearing every in-flight UI sub-state
//! whose replies are filtered by that epoch.

use crate::hub_error::Plain;
use crate::integrations::HubInfo;
use crate::state::{ConnectAttempt, ReconnectSchedule, SessionState};

/// Monotonic identifier of one live session generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SessionEpoch(u64);

impl SessionEpoch {
    /// Raw numeric generation carried on transport effects and [`crate::state::Msg::Session`].
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Sealed owner of the monotonic session epoch, the active [`SessionState`], and the last
/// connected hub's `bus_id`.
///
/// All fields are module-private: callers can only transition [`SessionState`] or advance the
/// epoch through [`SessionGate::step`] (or [`SessionGate::reset`]), which always pairs an epoch
/// bump with an [`Invalidation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGate {
    epoch: SessionEpoch,
    state: SessionState,
    last_bus_id: Option<String>,
}

impl Default for SessionGate {
    fn default() -> Self {
        Self {
            epoch: SessionEpoch::default(),
            state: SessionState::Demo,
            last_bus_id: None,
        }
    }
}

/// Events that can transition the session lifecycle or advance its epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    EnterDemo,
    OpenConnect,
    /// Prefill the Connect screen from an external sign-in URL. Only accepted from `Demo` or
    /// `SignedOut` so a link can never hijack a live session or an in-flight connect attempt.
    OpenUrl {
        notice: String,
    },
    SignOut,
    /// Start reading the local hub's token from `SignedOut` when a loopback hub was discovered.
    BeginLocalTokenRead,
    /// Return to `SignedOut` with a notice when reading the local hub's token failed.
    LocalTokenFailed {
        notice: String,
    },
    BeginConnect {
        clear_hub: bool,
    },
    RetryConnect,
    SnapshotLoaded {
        bus_id: String,
        principal: String,
        grant_epoch: u64,
    },
    TransportOffline {
        problem: Plain,
        transient: bool,
        needs_new_token: bool,
        delay_ms: u64,
    },
    ReconnectDue {
        generation: u64,
    },
}

/// Reconciliation required whenever [`SessionGate::step`] advances the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalidation {
    /// Same-hub (or initial) epoch bump: cancel every in-flight request whose reply will now be
    /// dropped and restore unconfirmed optimistic writes, preserving cached read-only views.
    DropInFlight { new_epoch: SessionEpoch },
    /// Hub switch, sign-out, or demo entry: wipe all hub-derived state across every sub-machine.
    ClearHub { new_epoch: SessionEpoch },
}

/// Transport-facing effects emitted by [`SessionGate::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEffect {
    Bootstrap { epoch: SessionEpoch },
    StartSse { epoch: SessionEpoch },
    ScheduleReconnect { delay_ms: u64, epoch: SessionEpoch },
    ForgetConnection,
    ConnectLocalHub,
}

/// Outcome of one pure [`SessionGate::step`] transition.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTransition {
    pub invalidation: Option<Invalidation>,
    pub effects: Vec<SessionEffect>,
    /// `true` when the event was accepted rather than ignored as stale or disallowed.
    pub accepted: bool,
}

struct OfflineInput {
    attempt: u32,
    problem: Plain,
    transient: bool,
    needs_new_token: bool,
    delay_ms: u64,
}

impl SessionTransition {
    fn ignored(current: SessionState) -> (SessionState, Self) {
        (
            current,
            Self {
                invalidation: None,
                effects: Vec::new(),
                accepted: false,
            },
        )
    }

    fn accepted(
        next: SessionState,
        invalidation: Option<Invalidation>,
        effects: Vec<SessionEffect>,
    ) -> (SessionState, Self) {
        (
            next,
            Self {
                invalidation,
                effects,
                accepted: true,
            },
        )
    }
}

impl SessionGate {
    /// Creates a gate at epoch 0 holding `state`.
    pub(crate) fn new(state: SessionState) -> Self {
        let last_bus_id = match &state {
            SessionState::Connected { bus_id, .. } if !bus_id.is_empty() => Some(bus_id.clone()),
            SessionState::Demo
            | SessionState::SignedOut { .. }
            | SessionState::Connecting(_)
            | SessionState::Connected { .. }
            | SessionState::Offline { .. } => None,
        };
        Self {
            epoch: SessionEpoch::default(),
            state,
            last_bus_id,
        }
    }

    /// The active session lifecycle state.
    pub const fn state(&self) -> &SessionState {
        &self.state
    }

    /// The active session epoch.
    pub const fn epoch(&self) -> SessionEpoch {
        self.epoch
    }

    /// Whether a reply tagged with `epoch` belongs to the current session.
    pub const fn accepts(&self, epoch: SessionEpoch) -> bool {
        epoch.0 == self.epoch.0
    }

    /// Whether a reply tagged with raw `generation` belongs to the current session.
    pub const fn accepts_raw(&self, generation: u64) -> bool {
        generation == self.epoch.0
    }

    /// Updates the Connect form notice without changing the active [`SessionState`] variant.
    pub(crate) fn set_signed_out_notice(&mut self, next: Option<String>) {
        if let SessionState::SignedOut { notice, .. } = &mut self.state {
            *notice = next;
        }
    }

    /// Records a discovered loopback hub URL without changing the active [`SessionState`] variant.
    pub(crate) fn set_local_hub(&mut self, url: String) {
        if let SessionState::SignedOut { local_hub, .. } = &mut self.state {
            *local_hub = Some(url);
        }
    }

    /// Stores hub metadata for the currently connected session without changing its variant.
    pub(crate) fn set_hub_info(&mut self, info: HubInfo) {
        if let SessionState::Connected { hub_info, .. } = &mut self.state {
            *hub_info = Some(info);
        }
    }

    /// Refreshes the connected principal and grant epoch from SSE without changing the variant.
    pub(crate) fn update_connected_identity(&mut self, principal: String, grant_epoch: u64) {
        if let SessionState::Connected {
            principal: current,
            grant_epoch: epoch,
            ..
        } = &mut self.state
        {
            *current = principal;
            *epoch = grant_epoch;
        }
    }

    /// Replaces the owned [`SessionState`] (for headless scenes and tests), always advancing the
    /// epoch and returning the required [`Invalidation`].
    #[must_use]
    pub(crate) fn reset(&mut self, next: SessionState) -> Invalidation {
        let prev_bus = match &self.state {
            SessionState::Connected { bus_id, .. } if !bus_id.is_empty() => Some(bus_id.as_str()),
            SessionState::Demo
            | SessionState::SignedOut { .. }
            | SessionState::Connecting(_)
            | SessionState::Connected { .. }
            | SessionState::Offline { .. } => self.last_bus_id.as_deref(),
        };
        let switched = match &next {
            SessionState::Connected { bus_id, .. } => {
                !bus_id.is_empty() && prev_bus.is_some_and(|prev| prev != bus_id)
            }
            SessionState::Demo
            | SessionState::SignedOut { .. }
            | SessionState::Connecting(_)
            | SessionState::Offline { .. } => false,
        };
        match &next {
            SessionState::Connected { bus_id, .. } => self.remember_bus(bus_id),
            SessionState::Demo => self.last_bus_id = None,
            SessionState::SignedOut { .. }
            | SessionState::Connecting(_)
            | SessionState::Offline { .. } => {}
        }
        let new_epoch = self.bump();
        self.state = next;
        if switched {
            Invalidation::ClearHub { new_epoch }
        } else {
            Invalidation::DropInFlight { new_epoch }
        }
    }

    fn bump(&mut self) -> SessionEpoch {
        self.epoch = SessionEpoch(self.epoch.0.saturating_add(1));
        self.epoch
    }

    fn remember_bus(&mut self, bus_id: &str) {
        self.last_bus_id = (!bus_id.is_empty()).then(|| bus_id.to_owned());
    }

    fn begin_connect(
        &mut self,
        next: SessionState,
        clear_hub: bool,
    ) -> (SessionState, SessionTransition) {
        let new_epoch = self.bump();
        let invalidation = if clear_hub {
            self.last_bus_id = None;
            Invalidation::ClearHub { new_epoch }
        } else {
            Invalidation::DropInFlight { new_epoch }
        };
        SessionTransition::accepted(
            next,
            Some(invalidation),
            vec![SessionEffect::Bootstrap { epoch: new_epoch }],
        )
    }

    fn snapshot_loaded(
        &mut self,
        switched: bool,
        bus_id: String,
        principal: String,
        grant_epoch: u64,
    ) -> (SessionState, SessionTransition) {
        self.remember_bus(&bus_id);
        let new_epoch = self.bump();
        let invalidation = if switched {
            Invalidation::ClearHub { new_epoch }
        } else {
            Invalidation::DropInFlight { new_epoch }
        };
        SessionTransition::accepted(
            SessionState::Connected {
                bus_id,
                principal,
                grant_epoch,
                hub_info: None,
            },
            Some(invalidation),
            vec![SessionEffect::StartSse { epoch: new_epoch }],
        )
    }

    fn offline_from_active(&mut self, input: OfflineInput) -> (SessionState, SessionTransition) {
        let new_epoch = self.bump();
        let invalidation = Some(Invalidation::DropInFlight { new_epoch });
        if input.needs_new_token {
            return SessionTransition::accepted(
                SessionState::SignedOut {
                    notice: Some(input.problem.sentence()),
                    local_hub: None,
                },
                invalidation,
                vec![SessionEffect::ForgetConnection],
            );
        }
        if !input.transient {
            return SessionTransition::accepted(
                SessionState::Offline {
                    problem: input.problem,
                    schedule: ReconnectSchedule::None,
                },
                invalidation,
                Vec::new(),
            );
        }
        SessionTransition::accepted(
            SessionState::Offline {
                problem: input.problem,
                schedule: ReconnectSchedule::Scheduled {
                    attempt: input.attempt.saturating_add(1),
                    delay_ms: input.delay_ms,
                    generation: new_epoch.get(),
                },
            },
            invalidation,
            vec![SessionEffect::ScheduleReconnect {
                delay_ms: input.delay_ms,
                epoch: new_epoch,
            }],
        )
    }

    /// Pure, exhaustive transition over `(SessionState, SessionEvent)`.
    ///
    /// Every arm that advances `self.epoch` emits `Some(Invalidation::...)`.
    pub(crate) fn step(&mut self, event: SessionEvent) -> SessionTransition {
        let current = std::mem::replace(&mut self.state, SessionState::signed_out());
        let (next, transition) = match (current, event) {
            (
                SessionState::Demo
                | SessionState::SignedOut { .. }
                | SessionState::Connecting(
                    ConnectAttempt::Automatic { .. }
                    | ConnectAttempt::Manual { .. }
                    | ConnectAttempt::ReadingLocalToken { .. },
                )
                | SessionState::Connected { .. }
                | SessionState::Offline { .. },
                SessionEvent::EnterDemo,
            ) => {
                let new_epoch = self.bump();
                self.last_bus_id = None;
                SessionTransition::accepted(
                    SessionState::Demo,
                    Some(Invalidation::ClearHub { new_epoch }),
                    Vec::new(),
                )
            }

            (
                SessionState::Demo
                | SessionState::SignedOut { .. }
                | SessionState::Connecting(
                    ConnectAttempt::Automatic { .. }
                    | ConnectAttempt::Manual { .. }
                    | ConnectAttempt::ReadingLocalToken { .. },
                )
                | SessionState::Connected { .. }
                | SessionState::Offline { .. },
                SessionEvent::SignOut,
            ) => {
                let new_epoch = self.bump();
                self.last_bus_id = None;
                SessionTransition::accepted(
                    SessionState::signed_out(),
                    Some(Invalidation::ClearHub { new_epoch }),
                    vec![SessionEffect::ForgetConnection],
                )
            }

            (SessionState::Demo, SessionEvent::OpenConnect) => {
                let new_epoch = self.bump();
                self.last_bus_id = None;
                SessionTransition::accepted(
                    SessionState::signed_out(),
                    Some(Invalidation::ClearHub { new_epoch }),
                    Vec::new(),
                )
            }
            (
                SessionState::SignedOut { .. }
                | SessionState::Connecting(
                    ConnectAttempt::Automatic { .. }
                    | ConnectAttempt::Manual { .. }
                    | ConnectAttempt::ReadingLocalToken { .. },
                )
                | SessionState::Offline { .. },
                SessionEvent::OpenConnect,
            ) => {
                let new_epoch = self.bump();
                SessionTransition::accepted(
                    SessionState::signed_out(),
                    Some(Invalidation::DropInFlight { new_epoch }),
                    Vec::new(),
                )
            }
            (SessionState::Connected { bus_id, .. }, SessionEvent::OpenConnect) => {
                self.remember_bus(&bus_id);
                let new_epoch = self.bump();
                SessionTransition::accepted(
                    SessionState::signed_out(),
                    Some(Invalidation::DropInFlight { new_epoch }),
                    Vec::new(),
                )
            }

            (SessionState::Demo, SessionEvent::OpenUrl { notice }) => {
                let new_epoch = self.bump();
                self.last_bus_id = None;
                SessionTransition::accepted(
                    SessionState::SignedOut {
                        notice: Some(notice),
                        local_hub: None,
                    },
                    Some(Invalidation::ClearHub { new_epoch }),
                    Vec::new(),
                )
            }
            (SessionState::SignedOut { .. }, SessionEvent::OpenUrl { notice }) => {
                SessionTransition::accepted(
                    SessionState::SignedOut {
                        notice: Some(notice),
                        local_hub: None,
                    },
                    None,
                    Vec::new(),
                )
            }
            (
                current @ (SessionState::Connecting(
                    ConnectAttempt::Automatic { .. }
                    | ConnectAttempt::Manual { .. }
                    | ConnectAttempt::ReadingLocalToken { .. },
                )
                | SessionState::Connected { .. }
                | SessionState::Offline { .. }),
                SessionEvent::OpenUrl { .. },
            ) => SessionTransition::ignored(current),

            (SessionState::Demo, SessionEvent::BeginConnect { clear_hub: _ }) => {
                self.begin_connect(SessionState::connecting(), true)
            }
            (
                SessionState::SignedOut { local_hub, .. }
                | SessionState::Connecting(ConnectAttempt::Manual { local_hub }),
                SessionEvent::BeginConnect { clear_hub },
            ) => self.begin_connect(
                SessionState::Connecting(ConnectAttempt::Manual { local_hub }),
                clear_hub,
            ),
            (
                SessionState::Connecting(ConnectAttempt::ReadingLocalToken { url }),
                SessionEvent::BeginConnect { clear_hub },
            ) => self.begin_connect(
                SessionState::Connecting(ConnectAttempt::Manual {
                    local_hub: Some(url),
                }),
                clear_hub,
            ),
            (
                SessionState::Connecting(ConnectAttempt::Automatic { .. })
                | SessionState::Offline { .. },
                SessionEvent::BeginConnect { clear_hub },
            ) => self.begin_connect(SessionState::connecting(), clear_hub),
            (SessionState::Connected { bus_id, .. }, SessionEvent::BeginConnect { clear_hub }) => {
                if !clear_hub {
                    self.remember_bus(&bus_id);
                }
                self.begin_connect(SessionState::connecting(), clear_hub)
            }

            (
                current @ (SessionState::Demo
                | SessionState::SignedOut { .. }
                | SessionState::Connecting(
                    ConnectAttempt::Manual { .. } | ConnectAttempt::ReadingLocalToken { .. },
                )),
                SessionEvent::RetryConnect,
            ) => SessionTransition::ignored(current),
            (
                SessionState::Connecting(ConnectAttempt::Automatic {
                    previous_problem, ..
                }),
                SessionEvent::RetryConnect,
            ) => self.begin_connect(
                SessionState::Connecting(ConnectAttempt::Automatic {
                    attempt: 0,
                    previous_problem,
                }),
                false,
            ),
            (SessionState::Connected { bus_id, .. }, SessionEvent::RetryConnect) => {
                self.remember_bus(&bus_id);
                self.begin_connect(
                    SessionState::Connecting(ConnectAttempt::Automatic {
                        attempt: 0,
                        previous_problem: None,
                    }),
                    false,
                )
            }
            (SessionState::Offline { problem, .. }, SessionEvent::RetryConnect) => self
                .begin_connect(
                    SessionState::Connecting(ConnectAttempt::Automatic {
                        attempt: 0,
                        previous_problem: Some(problem),
                    }),
                    false,
                ),

            (
                current @ (SessionState::Demo
                | SessionState::SignedOut { .. }
                | SessionState::Connecting(ConnectAttempt::ReadingLocalToken { .. })),
                SessionEvent::SnapshotLoaded { .. },
            ) => SessionTransition::ignored(current),
            (
                SessionState::Connecting(
                    ConnectAttempt::Automatic { .. } | ConnectAttempt::Manual { .. },
                )
                | SessionState::Offline { .. },
                SessionEvent::SnapshotLoaded {
                    bus_id,
                    principal,
                    grant_epoch,
                },
            ) => {
                let switched = self
                    .last_bus_id
                    .as_deref()
                    .is_some_and(|prev| prev != bus_id);
                self.snapshot_loaded(switched, bus_id, principal, grant_epoch)
            }
            (
                SessionState::Connected {
                    bus_id: prev_bus_id,
                    ..
                },
                SessionEvent::SnapshotLoaded {
                    bus_id,
                    principal,
                    grant_epoch,
                },
            ) => {
                let switched = !prev_bus_id.is_empty() && prev_bus_id != bus_id;
                self.snapshot_loaded(switched, bus_id, principal, grant_epoch)
            }

            (
                current @ (SessionState::Demo
                | SessionState::SignedOut { .. }
                | SessionState::Connecting(ConnectAttempt::ReadingLocalToken { .. })),
                SessionEvent::TransportOffline { .. },
            ) => SessionTransition::ignored(current),
            (
                SessionState::Connecting(ConnectAttempt::Manual { local_hub }),
                SessionEvent::TransportOffline {
                    problem,
                    transient: _,
                    needs_new_token,
                    delay_ms: _,
                },
            ) => {
                let new_epoch = self.bump();
                let effects = if needs_new_token {
                    vec![SessionEffect::ForgetConnection]
                } else {
                    Vec::new()
                };
                SessionTransition::accepted(
                    SessionState::SignedOut {
                        notice: Some(problem.sentence()),
                        local_hub,
                    },
                    Some(Invalidation::DropInFlight { new_epoch }),
                    effects,
                )
            }
            (
                SessionState::Connecting(ConnectAttempt::Automatic { attempt, .. }),
                SessionEvent::TransportOffline {
                    problem,
                    transient,
                    needs_new_token,
                    delay_ms,
                },
            ) => self.offline_from_active(OfflineInput {
                attempt,
                problem,
                transient,
                needs_new_token,
                delay_ms,
            }),
            (
                SessionState::Connected { bus_id, .. },
                SessionEvent::TransportOffline {
                    problem,
                    transient,
                    needs_new_token,
                    delay_ms,
                },
            ) => {
                self.remember_bus(&bus_id);
                self.offline_from_active(OfflineInput {
                    attempt: 0,
                    problem,
                    transient,
                    needs_new_token,
                    delay_ms,
                })
            }
            (
                SessionState::Offline { schedule, .. },
                SessionEvent::TransportOffline {
                    problem,
                    transient,
                    needs_new_token,
                    delay_ms,
                },
            ) => {
                let attempt = match schedule {
                    ReconnectSchedule::None => 0,
                    ReconnectSchedule::Scheduled { attempt, .. } => attempt,
                };
                self.offline_from_active(OfflineInput {
                    attempt,
                    problem,
                    transient,
                    needs_new_token,
                    delay_ms,
                })
            }

            (
                SessionState::Offline {
                    problem,
                    schedule:
                        ReconnectSchedule::Scheduled {
                            attempt,
                            delay_ms,
                            generation: expected,
                        },
                },
                SessionEvent::ReconnectDue { generation },
            ) => {
                if generation == expected && self.accepts_raw(generation) {
                    SessionTransition::accepted(
                        SessionState::Connecting(ConnectAttempt::Automatic {
                            attempt,
                            previous_problem: Some(problem),
                        }),
                        None,
                        vec![SessionEffect::Bootstrap { epoch: self.epoch }],
                    )
                } else {
                    SessionTransition::ignored(SessionState::Offline {
                        problem,
                        schedule: ReconnectSchedule::Scheduled {
                            attempt,
                            delay_ms,
                            generation: expected,
                        },
                    })
                }
            }
            (
                current @ (SessionState::Demo
                | SessionState::SignedOut { .. }
                | SessionState::Connecting(
                    ConnectAttempt::Automatic { .. }
                    | ConnectAttempt::Manual { .. }
                    | ConnectAttempt::ReadingLocalToken { .. },
                )
                | SessionState::Connected { .. }
                | SessionState::Offline {
                    schedule: ReconnectSchedule::None,
                    ..
                }),
                SessionEvent::ReconnectDue { .. },
            ) => SessionTransition::ignored(current),

            (
                SessionState::SignedOut {
                    local_hub: Some(url),
                    ..
                },
                SessionEvent::BeginLocalTokenRead,
            ) => SessionTransition::accepted(
                SessionState::Connecting(ConnectAttempt::ReadingLocalToken { url }),
                None,
                vec![SessionEffect::ConnectLocalHub],
            ),
            (
                current @ (SessionState::Demo
                | SessionState::SignedOut {
                    local_hub: None, ..
                }
                | SessionState::Connecting(
                    ConnectAttempt::Automatic { .. }
                    | ConnectAttempt::Manual { .. }
                    | ConnectAttempt::ReadingLocalToken { .. },
                )
                | SessionState::Connected { .. }
                | SessionState::Offline { .. }),
                SessionEvent::BeginLocalTokenRead,
            ) => SessionTransition::ignored(current),

            (
                SessionState::Connecting(ConnectAttempt::ReadingLocalToken { url }),
                SessionEvent::LocalTokenFailed { notice },
            ) => SessionTransition::accepted(
                SessionState::SignedOut {
                    notice: Some(notice),
                    local_hub: Some(url),
                },
                None,
                Vec::new(),
            ),
            (
                current @ (SessionState::Demo
                | SessionState::SignedOut { .. }
                | SessionState::Connecting(
                    ConnectAttempt::Automatic { .. } | ConnectAttempt::Manual { .. },
                )
                | SessionState::Connected { .. }
                | SessionState::Offline { .. }),
                SessionEvent::LocalTokenFailed { .. },
            ) => SessionTransition::ignored(current),
        };
        self.state = next;
        transition
    }
}

#[cfg(test)]
mod tests {
    use crate::devices::command::DeviceAction;
    use crate::hub_error::HubError;
    use crate::manage::form::Form;
    use crate::manage::{
        Adding, AddingScreen, AdminOp, AppleBack, Details, DetailsOp, DetailsScreen, Load,
        ManageMsg, ManagePage, PairingPhase, PairingView, PendingPairingOp, samples, wire,
    };
    use crate::rooms::{DeviceRename, Picker, PickerStep, RenameStep, RoomEdit};
    use crate::state::{
        DryRunState, Effect, Msg, Section, SessionState, State, SystemTab, update,
    };

    fn connected(bus_id: &str) -> State {
        let mut s = State::default().with_session(SessionState::Connected {
            hub_info: None,
            bus_id: bus_id.to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        });
        s.rooms.bus_id = bus_id.to_owned();
        s
    }

    fn snapshot(bus_id: &str) -> crate::client::ServerSnapshot {
        let mut snap = crate::empty_snapshot();
        snap.health.bus_id = bus_id.to_owned();
        snap
    }

    fn admin_ops(effects: &[Effect]) -> Vec<AdminOp> {
        effects
            .iter()
            .filter_map(|e| match e {
                Effect::Admin(call) => Some(call.op.clone()),
                _ => None,
            })
            .collect()
    }

    fn seed_pending_substates(s: &mut State) {
        s.section = Section::System;
        s.system_tab = SystemTab::Integrations;
        // Start catalog + found loads via the real handler so private loading flags are set.
        let fx = crate::manage::on_shown(s);
        assert!(admin_ops(&fx).contains(&AdminOp::Catalog));
        assert!(admin_ops(&fx).contains(&AdminOp::Found));
        assert_eq!(s.manage.catalog, Load::Loading { epoch: s.session_epoch() });
        s.manage.homekit = Load::Loading { epoch: s.session_epoch() };

        // DeviceUi: both an approval-held entry and a slow-change entry that never age out.
        s.devices.mark_pending("/home/entry/front-lock", DeviceAction::Unlock);
        s.devices.mark_pending("/home/kitchen/counter", DeviceAction::TurnOn);
        s.devices
            .pending
            .get_mut("/home/kitchen/counter")
            .unwrap()
            .awaiting_approval = true;

        // Rooms: optimistic move, creating picker, saving rename, and saving settings edit.
        s.rooms
            .pending
            .insert("/shelly/porch-plug".to_owned(), Some("hallway".to_owned()));
        s.rooms.picker = Some(Picker {
            path: "/shelly/porch-plug".to_owned(),
            step: PickerStep::Creating,
        });
        s.rooms.rename = Some(DeviceRename {
            path: "/shelly/porch-plug".to_owned(),
            step: RenameStep::Saving,
        });
        s.rooms.settings.operation = RoomEdit::Saving {
            id: "hallway".to_owned(),
            name: "Hall".to_owned(),
        };

        // Approval submitting flag and dry-run spinner.
        if let Some(first) = s.approvals.first_mut() {
            first.submitting = true;
        }
        s.dry_run = DryRunState::Running;
    }

    fn assert_pending_cleared(s: &State) {
        assert!(s.devices.pending.is_empty(), "device pending: {:?}", s.devices.pending);
        assert!(s.rooms.pending.is_empty(), "room pending: {:?}", s.rooms.pending);
        assert!(s.rooms.provisional.is_none());
        assert!(matches!(
            s.rooms.picker.as_ref().map(|p| &p.step),
            Some(PickerStep::Naming { error: Some(_) })
        ));
        assert!(matches!(
            s.rooms.rename.as_ref().map(|r| &r.step),
            Some(RenameStep::Editing { error: Some(_) })
        ));
        assert!(matches!(
            &s.rooms.settings.operation,
            RoomEdit::Editing { id, error: Some(_) } if id == "hallway"
        ));
        assert!(s.approvals.iter().all(|a| !a.submitting));
        assert!(!s.dry_run.running());
        assert!(!matches!(s.manage.homekit, Load::Loading { .. }));
    }

    #[test]
    fn offline_retry_and_snapshot_all_cancel_inflight_substates_and_unwedge_manage() {
        // 1. Transient offline clears stuck spinners and allows reconnect to refetch.
        let mut s = connected("bus-1");
        seed_pending_substates(&mut s);
        let gen_before = s.session_generation();
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert!(s.session_generation() > gen_before);
        assert_eq!(s.manage.catalog, Load::Idle);
        assert_pending_cleared(&s);

        let fx = update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot("bus-1"))));
        let ops = admin_ops(&fx);
        assert!(ops.contains(&AdminOp::Catalog), "catalog must refetch: {ops:?}");
        assert!(ops.contains(&AdminOp::Found), "found must refetch: {ops:?}");

        // 2. RetryConnect directly from Connected also cancels in-flight state.
        let mut s = connected("bus-1");
        seed_pending_substates(&mut s);
        let gen_before = s.session_generation();
        let _ = update(&mut s, Msg::RetryConnect);
        assert!(s.session_generation() > gen_before);
        assert_eq!(s.manage.catalog, Load::Idle);
        assert_pending_cleared(&s);

        // 3. Direct SnapshotLoaded (same bus) cancels in-flight state and immediately refetches.
        let mut s = connected("bus-1");
        seed_pending_substates(&mut s);
        let gen_before = s.session_generation();
        let fx = update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot("bus-1"))));
        assert!(s.session_generation() > gen_before);
        assert_pending_cleared(&s);
        let ops = admin_ops(&fx);
        assert!(ops.contains(&AdminOp::Catalog), "catalog must refetch: {ops:?}");
        assert!(ops.contains(&AdminOp::Found), "found must refetch: {ops:?}");
    }

    #[test]
    fn transient_offline_unwedges_catalog_refresh_and_manage_screens() {
        let mut s = connected("bus-1");
        s.manage.catalog = Load::Ready(samples::catalog());
        let fx = update(&mut s, Msg::Manage(ManageMsg::ReloadCatalog));
        assert!(admin_ops(&fx).contains(&AdminOp::Catalog));

        // Disconnect drops the refresh reply; after reconnect, ReloadCatalog must send again.
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert!(s.manage.catalog.ready().is_some(), "cached catalog stays visible");
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot("bus-1"))));
        let fx = update(&mut s, Msg::Manage(ManageMsg::ReloadCatalog));
        assert!(admin_ops(&fx).contains(&AdminOp::Catalog), "refresh must not stay wedged");

        // DetailsScreen::Loading -> Unavailable.
        s.manage.page = ManagePage::Details(DetailsScreen::Loading { id: "shelly".to_owned() });
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert!(matches!(
            &s.manage.page,
            ManagePage::Details(DetailsScreen::Unavailable { id, .. }) if id == "shelly"
        ));

        // DetailsOp::Submitting -> Editing with error; Removing / Toggling -> Idle with error.
        let settings = wire::settings_from(&samples::settings_json("shelly").unwrap()).unwrap();
        for op in [
            DetailsOp::Submitting(Form::default()),
            DetailsOp::Removing,
            DetailsOp::Toggling { target: false },
        ] {
            let mut s = connected("bus-1");
            let was_submitting = matches!(op, DetailsOp::Submitting(_));
            s.manage.page = ManagePage::Details(DetailsScreen::Ready(Box::new(Details {
                id: "shelly".to_owned(),
                settings: settings.clone(),
                op,
                error: None,
                notice: None,
            })));
            let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
            let ManagePage::Details(DetailsScreen::Ready(details)) = &s.manage.page else {
                panic!("expected ready details");
            };
            assert!(details.error.is_some());
            if was_submitting {
                assert!(matches!(details.op, DetailsOp::Editing(_)));
            } else {
                assert_eq!(details.op, DetailsOp::Idle);
            }
        }

        // AddingScreen::Sending -> Form { error }; Pairing Pending/Polling -> Failed.
        let entry = samples::catalog().into_iter().next().unwrap();
        let mut s = connected("bus-1");
        s.manage.page = ManagePage::Add(Box::new(Adding {
            entry: entry.clone(),
            form: Form::default(),
            found_id: None,
            screen: AddingScreen::Sending,
        }));
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert!(matches!(
            &s.manage.page,
            ManagePage::Add(a) if matches!(a.screen, AddingScreen::Form { error: Some(_) })
        ));

        for phase in [
            PairingPhase::Pending(PendingPairingOp::Cancel),
            PairingPhase::Polling(None),
        ] {
            let mut s = connected("bus-1");
            s.manage.page = ManagePage::Add(Box::new(Adding {
                entry: entry.clone(),
                form: Form::default(),
                found_id: None,
                screen: AddingScreen::Pairing(Box::new(PairingView {
                    pairing_id: "p-1".to_owned(),
                    phase,
                    message: None,
                })),
            }));
            let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
            assert!(matches!(
                &s.manage.page,
                ManagePage::Add(a) if matches!(
                    &a.screen,
                    AddingScreen::Pairing(v) if v.phase == PairingPhase::Failed && v.message.is_some()
                )
            ));
        }

        // AppleHome while homekit is Loading becomes Failed (offers Retry instead of spinning).
        let mut s = connected("bus-1");
        s.manage.page = ManagePage::AppleHome { back: AppleBack::List };
        s.manage.homekit = Load::Loading { epoch: s.session_epoch() };
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert!(matches!(s.manage.homekit, Load::Failed(_)));
    }

    #[test]
    fn switching_bus_id_on_snapshot_clears_previous_hub_manage_and_rooms() {
        let mut s = connected("bus-1");
        s.manage.catalog = Load::Ready(samples::catalog());
        s.devices.expanded.insert("/home/kitchen/counter".to_owned());
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot("bus-2"))));
        assert_eq!(s.manage.catalog, Load::Idle);
        assert!(s.devices.expanded.is_empty());
        assert_eq!(s.rooms.bus_id, "bus-2");
    }

    #[test]
    fn non_transient_offline_and_revoked_token_bump_epoch_and_clear_pending() {
        let mut s = connected("bus-1");
        seed_pending_substates(&mut s);
        let old = s.session_generation();
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unauthorized));
        assert!(s.session_generation() > old);
        assert_pending_cleared(&s);
        assert!(s.connection().form_open());

        let mut s = connected("bus-1");
        seed_pending_substates(&mut s);
        let old = s.session_generation();
        let _ = update(&mut s, Msg::TransportOffline(HubError::UnexpectedReply));
        assert!(s.session_generation() > old);
        assert_pending_cleared(&s);
    }

    #[test]
    fn rooms_adding_and_removing_operations_unwedge_on_offline() {
        let mut s = connected("bus-1");
        s.rooms.settings.operation = RoomEdit::Adding;
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert_eq!(s.rooms.settings.operation, RoomEdit::Idle);
        assert!(s.rooms.settings.add_error.is_some());

        let mut s = connected("bus-1");
        s.rooms.settings.operation = RoomEdit::Removing { id: "hallway".to_owned() };
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert_eq!(s.rooms.settings.operation, RoomEdit::Idle);
        assert!(s.rooms.settings.notice.is_some());
    }

    #[test]
    fn sealed_session_transitions_always_invalidate_and_gate_local_token_reads() {
        use super::SessionEvent;
        use crate::state::ConnectAttempt;

        let mut s = connected("bus-1");
        seed_pending_substates(&mut s);
        let before = s.session_epoch();

        // advance_session bumps the epoch and cancels in-flight sub-states atomically.
        let fx = s.advance_session(SessionEvent::RetryConnect).expect("accepted");
        assert!(s.session_epoch() > before);
        assert_eq!(fx, vec![Effect::Bootstrap { generation: s.session_generation() }]);
        assert_pending_cleared(&s);
        assert_eq!(s.manage.catalog, Load::Idle);

        // reset_session to a different bus_id clears hub-derived state and bumps the epoch.
        let mut s = connected("bus-1");
        s.manage.catalog = Load::Ready(samples::catalog());
        s.devices.expanded.insert("/home/kitchen/counter".to_owned());
        let before = s.session_epoch();
        s.reset_session(SessionState::Connected {
            hub_info: None,
            bus_id: "bus-2".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        });
        assert!(s.session_epoch() > before);
        assert_eq!(s.manage.catalog, Load::Idle);
        assert!(s.devices.expanded.is_empty());

        // Local token read transitions go strictly through SessionGate.
        let mut s = State::new(None, None);
        assert!(s.advance_session(SessionEvent::BeginLocalTokenRead).is_none());
        let _ = update(&mut s, Msg::LocalHubFound("http://127.0.0.1:8787".to_owned()));
        let fx = update(&mut s, Msg::ConnectLocalHub);
        if cfg!(any(target_arch = "wasm32", target_os = "ios")) {
            assert!(fx.is_empty());
        } else {
            assert_eq!(fx, vec![Effect::ConnectLocalHub]);
            assert!(matches!(
                s.connection(),
                SessionState::Connecting(ConnectAttempt::ReadingLocalToken { url })
                    if url == "http://127.0.0.1:8787"
            ));
            let _ = update(&mut s, Msg::LocalHubProblem("Cannot read token.".to_owned()));
            assert_eq!(
                s.connection(),
                &SessionState::SignedOut {
                    notice: Some("Cannot read token.".to_owned()),
                    local_hub: Some("http://127.0.0.1:8787".to_owned()),
                }
            );
        }
    }

    #[test]
    fn manage_load_phases_are_epoch_tagged_and_recover_from_stale_epochs() {
        let mut s = connected("bus-1");
        let epoch1 = s.session_epoch();
        let fx = crate::manage::on_shown(&mut s);
        assert!(admin_ops(&fx).contains(&AdminOp::Catalog));
        assert!(admin_ops(&fx).contains(&AdminOp::Found));
        assert_eq!(s.manage.catalog, Load::Loading { epoch: epoch1 });

        // Transitioning a Ready catalog into a refresh tags it with the active epoch.
        s.manage.catalog = Load::Ready(samples::catalog());
        let fx = update(&mut s, Msg::Manage(ManageMsg::ReloadCatalog));
        assert!(admin_ops(&fx).contains(&AdminOp::Catalog));
        assert!(matches!(
            &s.manage.catalog,
            Load::Refreshing { epoch, .. } if *epoch == epoch1
        ));

        // Even if a stale-epoch Loading or Refreshing value is present, a new epoch refetches.
        let _ = update(&mut s, Msg::TransportOffline(HubError::Unreachable));
        assert!(matches!(s.manage.catalog, Load::Ready(_)));
        let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(snapshot("bus-1"))));
        let epoch2 = s.session_epoch();
        assert!(epoch2 > epoch1);

        s.manage.catalog = Load::Loading { epoch: epoch1 };
        let fx = crate::manage::on_shown(&mut s);
        assert!(admin_ops(&fx).contains(&AdminOp::Catalog));
        assert_eq!(s.manage.catalog, Load::Loading { epoch: epoch2 });

        s.manage.catalog = Load::Refreshing {
            value: samples::catalog(),
            epoch: epoch1,
        };
        let fx = update(&mut s, Msg::Manage(ManageMsg::ReloadCatalog));
        assert!(admin_ops(&fx).contains(&AdminOp::Catalog));
        assert!(matches!(
            &s.manage.catalog,
            Load::Refreshing { epoch, .. } if *epoch == epoch2
        ));
    }
}
