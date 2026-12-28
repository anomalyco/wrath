//! Sealed state machine for one Z-Wave controller-management session.
//!
//! [`SessionPhase`] is private to this module so callers can only advance an
//! [`InclusionSession`] through [`InclusionSession::plan`], [`InclusionSession::commit`],
//! [`InclusionSession::confirm`], [`InclusionSession::rollback`],
//! [`InclusionSession::reset`], and [`InclusionSession::on_event`]. Cancelling an S2
//! bootstrap is its own phase rather than a sibling boolean, so it cannot coexist with an
//! active operation and survives [`InclusionSession::rollback`] of a later refused command
//! unless a terminal inclusion event arrived in the meantime.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocol::MAX_SUPPORTED_SCHEMA_VERSION;

use super::{
    ControllerAction, ControllerCommand, ControllerError, ControllerEvent, ControllerOutcome,
    ControllerSnapshot, ControllerStatus, InclusionSessionState, InclusionStrategy, SecurityGrant,
    ServerInclusionState, CANCEL_BOOTSTRAP_MIN_SCHEMA_VERSION, REBUILD_ROUTES_MIN_SCHEMA_VERSION,
    S2_INCLUSION_MIN_SCHEMA_VERSION,
};

/// Shared `Idle` value returned by reference while in [`SessionPhase::CancelledBootstrap`],
/// keeping the `zwave.controller_status@1` wire schema and `&InclusionSessionState`
/// accessors unchanged without cloning.
static IDLE_STATE: InclusionSessionState = InclusionSessionState::Idle;

/// Process-unique identifier generator for newly constructed [`InclusionSession`]s so an
/// [`Undo`] can never be applied to a different session, even at the same revision and
/// phase. Read only in constructors; every transition method stays pure.
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Internal phase of an [`InclusionSession`].
///
/// Wraps [`InclusionSessionState`] with one extra, mutually exclusive variant for a
/// cancelled S2 bootstrap so `state` and `Undo` track it as a single source of truth.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionPhase {
    /// S2 bootstrap was cancelled by this session. Published externally as
    /// [`InclusionSessionState::Idle`], while ignoring stale `GrantSecurityClasses` and
    /// `ValidateDskAndEnterPin` prompts until `NodeAdded`, `InclusionFailed`, or another
    /// committed action or server-started operation moves the session on.
    CancelledBootstrap,
    /// Every other phase, matching the published [`InclusionSessionState`] 1:1.
    Published(InclusionSessionState),
}

impl SessionPhase {
    fn as_public(&self) -> &InclusionSessionState {
        match self {
            Self::CancelledBootstrap => &IDLE_STATE,
            Self::Published(state) => state,
        }
    }
}

/// A checked step: the state to move to and the command that moves the server there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    next: SessionPhase,
    command: ControllerCommand,
    outcome: Option<ControllerOutcome>,
}

impl Transition {
    fn new(
        next: SessionPhase,
        command: ControllerCommand,
        outcome: Option<ControllerOutcome>,
    ) -> Self {
        Self {
            next,
            command,
            outcome,
        }
    }

    /// State after the command is sent.
    pub fn next(&self) -> &InclusionSessionState {
        self.next.as_public()
    }

    /// Command to send.
    pub fn command(&self) -> &ControllerCommand {
        &self.command
    }
}

/// Lifecycle of one entry in [`InclusionSession`]'s unconfirmed commit chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitStatus {
    /// Sent to the server and not yet confirmed or refused.
    InFlight,
    /// Refused while a newer commit remained in flight above it; unwound once every
    /// descendant commit is also refused.
    Refused,
}

/// One unconfirmed commit retained so overlapping refusals unwind cleanly in either
/// arrival order without losing ancestry or reusing revisions.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingCommit {
    revision: u64,
    parent_revision: u64,
    inclusion_ends: u64,
    previous: SessionPhase,
    previous_last: Option<ControllerOutcome>,
    committed: SessionPhase,
    committed_last: Option<ControllerOutcome>,
    status: CommitStatus,
}

/// The controller-management session for one server connection.
///
/// Intentionally does not implement [`Clone`]: each instance owns a unique identity and
/// revision allocator binding every [`Undo`] it issues, so duplicating a session would let
/// sibling branches share undo identities.
#[derive(Debug, PartialEq, Eq)]
pub struct InclusionSession {
    /// Unique identity of this session instance, binding every [`Undo`] it issues.
    session_id: u64,
    phase: SessionPhase,
    last: Option<ControllerOutcome>,
    /// Negotiated server schema version; decides which commands exist.
    schema_version: u32,
    /// Revision of the current `(phase, last)` snapshot. Restored to a commit's parent
    /// revision when that commit rolls back cleanly, and moved to a fresh revision on
    /// every commit, reset, state-changing server event, or terminal-event-adjusted
    /// rollback.
    revision: u64,
    /// Strictly monotonic allocator for revisions so a rolled-back commit's revision is
    /// never reused by a subsequent commit.
    next_revision: u64,
    /// Monotonic count of terminal inclusion events (`InclusionFailed`, `NodeAdded`)
    /// observed on this session, including while another operation owns `phase`.
    inclusion_ends: u64,
    /// Uninterrupted chain of unconfirmed commits ending at `revision`, oldest first.
    /// Cleared whenever a reset, state-changing server event, or terminal-event-adjusted
    /// rollback supersedes the chain, and drained through [`Self::confirm`] as the server
    /// accepts commands.
    pending: Vec<PendingCommit>,
}

/// Identity of one commit, kept so a refused command can be undone with
/// [`InclusionSession::rollback`] or retired with [`InclusionSession::confirm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undo {
    session_id: u64,
    revision: u64,
    committed: SessionPhase,
    committed_last: Option<ControllerOutcome>,
}

impl Undo {
    /// State the commit moved to.
    pub fn committed(&self) -> &InclusionSessionState {
        self.committed.as_public()
    }
}

impl Default for InclusionSession {
    fn default() -> Self {
        Self::for_schema_version(MAX_SUPPORTED_SCHEMA_VERSION)
    }
}

impl InclusionSession {
    /// A session with nothing in progress, for a server at the newest supported schema.
    pub fn new() -> Self {
        Self::default()
    }

    fn new_with_state(schema_version: u32, state: InclusionSessionState) -> Self {
        Self {
            session_id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            phase: SessionPhase::Published(state),
            last: None,
            schema_version,
            revision: 0,
            next_revision: 1,
            inclusion_ends: 0,
            pending: Vec::new(),
        }
    }

    fn alloc_revision(&mut self) -> u64 {
        let revision = self.next_revision;
        self.next_revision = self.next_revision.wrapping_add(1);
        revision
    }

    fn invalidate_pending(&mut self) {
        self.pending.clear();
        self.revision = self.alloc_revision();
    }

    fn find_in_flight(&self, undo: &Undo) -> Option<usize> {
        if self.session_id != undo.session_id {
            return None;
        }
        self.pending.iter().position(|entry| {
            entry.status == CommitStatus::InFlight
                && entry.revision == undo.revision
                && entry.committed == undo.committed
                && entry.committed_last == undo.committed_last
        })
    }

    /// A session with nothing in progress, for a server at `schema_version`.
    pub fn for_schema_version(schema_version: u32) -> Self {
        Self::new_with_state(schema_version, InclusionSessionState::Idle)
    }

    /// A session that resumes what the server's snapshot says is in progress.
    ///
    /// Inclusion mode resumes as `including` with the `default` strategy (the snapshot does
    /// not say which), exclusion mode as `excluding`, and a route rebuild as
    /// `rebuilding_routes`. `Busy` and `SmartStart` do not say what this client could stop,
    /// so they resume as idle; the server refuses anything that does not fit, and a grant
    /// or PIN prompt that arrives later is still followed (see [`InclusionSession::on_event`]).
    pub fn resume(schema_version: u32, snapshot: ControllerSnapshot) -> Self {
        let state = match snapshot.inclusion {
            ServerInclusionState::Including => InclusionSessionState::Including {
                strategy: InclusionStrategy::Default,
            },
            ServerInclusionState::Excluding => InclusionSessionState::Excluding,
            ServerInclusionState::Idle
            | ServerInclusionState::Busy
            | ServerInclusionState::SmartStart
            | ServerInclusionState::Unknown => {
                if snapshot.rebuilding_routes {
                    InclusionSessionState::Healing {
                        progress: BTreeMap::new(),
                    }
                } else {
                    InclusionSessionState::Idle
                }
            }
        };
        Self::new_with_state(schema_version, state)
    }

    /// `true` when route rebuilding must use the pre-schema-32 command names.
    pub fn uses_legacy_route_names(&self) -> bool {
        self.schema_version < REBUILD_ROUTES_MIN_SCHEMA_VERSION
    }

    /// Current state.
    pub fn state(&self) -> &InclusionSessionState {
        self.phase.as_public()
    }

    /// How the last operation ended.
    pub fn last(&self) -> Option<&ControllerOutcome> {
        self.last.as_ref()
    }

    /// The published status.
    pub fn status(&self) -> ControllerStatus {
        ControllerStatus {
            state: self.phase.as_public().clone(),
            last: self.last.clone(),
        }
    }

    /// Checks `action` against the current state without changing anything.
    pub fn plan(&self, action: ControllerAction) -> Result<Transition, ControllerError> {
        use ControllerAction as A;
        use ControllerCommand as Cmd;
        use ControllerOutcome as O;
        use InclusionSessionState::{
            AwaitingDskPin as Pin, AwaitingGrant as Grant, Bootstrapping as Boot,
            Excluding as Excl, Healing as Heal, Idle, Including as Incl,
        };
        use SessionPhase::{CancelledBootstrap as C, Published as P};

        let action_name = action.name();
        let transition = match (&self.phase, action) {
            (
                P(Idle) | C,
                A::BeginInclusion {
                    strategy,
                    allow_weak_security,
                },
            ) => {
                if self.schema_version < S2_INCLUSION_MIN_SCHEMA_VERSION {
                    return Err(ControllerError::ServerTooOld {
                        action: "begin_inclusion",
                        schema_version: self.schema_version,
                        needed: S2_INCLUSION_MIN_SCHEMA_VERSION,
                    });
                }
                if strategy.is_weak() && !allow_weak_security {
                    return Err(ControllerError::WeakSecurityNotApproved { strategy });
                }
                Transition::new(P(Incl { strategy }), Cmd::BeginInclusion(strategy), None)
            }
            (P(Incl { .. } | Boot { .. }), A::StopInclusion) => {
                Transition::new(P(Idle), Cmd::StopInclusion, Some(O::InclusionStopped))
            }
            (P(Grant { .. } | Pin { .. }), A::StopInclusion) => {
                // While the server waits for a grant or a PIN the controller has already left
                // inclusion mode, so only cancelling the bootstrap abandons the device.
                if self.schema_version < CANCEL_BOOTSTRAP_MIN_SCHEMA_VERSION {
                    // An older server has no way to abandon the device here. Saying "stopped"
                    // would hide a prompt that still needs an answer, so stay at the prompt.
                    return Err(ControllerError::ServerTooOld {
                        action: "stop_inclusion",
                        schema_version: self.schema_version,
                        needed: CANCEL_BOOTSTRAP_MIN_SCHEMA_VERSION,
                    });
                }
                Transition::new(C, Cmd::CancelSecureBootstrap, Some(O::InclusionStopped))
            }
            (
                P(Grant {
                    strategy,
                    requested_classes,
                    client_side_auth,
                }),
                A::GrantSecurityClasses {
                    classes,
                    allow_downgrade,
                },
            ) => {
                let grant = SecurityGrant::decide(
                    requested_classes,
                    *client_side_auth,
                    &classes,
                    allow_downgrade,
                )?;
                let next = P(Boot {
                    strategy: *strategy,
                });
                Transition::new(next, Cmd::GrantSecurityClasses(grant), None)
            }
            (P(Pin { strategy, .. }), A::EnterDskPin { pin }) => {
                let next = P(Boot {
                    strategy: *strategy,
                });
                Transition::new(next, Cmd::ValidateDskAndEnterPin(pin), None)
            }
            (P(Idle) | C, A::BeginExclusion) => Transition::new(P(Excl), Cmd::BeginExclusion, None),
            (P(Excl), A::StopExclusion) => {
                Transition::new(P(Idle), Cmd::StopExclusion, Some(O::ExclusionStopped))
            }
            (P(Idle) | C, A::BeginRebuildingRoutes { include_sleeping }) => {
                let next = P(Heal {
                    progress: BTreeMap::new(),
                });
                Transition::new(next, Cmd::BeginRebuildingRoutes { include_sleeping }, None)
            }
            (P(Heal { .. }), A::StopRebuildingRoutes) => Transition::new(
                P(Idle),
                Cmd::StopRebuildingRoutes,
                Some(O::RouteRebuildStopped),
            ),
            (
                P(Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. } | Excl | Heal { .. }),
                A::BeginInclusion { .. } | A::BeginExclusion | A::BeginRebuildingRoutes { .. },
            )
            | (C | P(Idle | Excl | Heal { .. }), A::StopInclusion)
            | (
                C | P(Idle | Incl { .. } | Pin { .. } | Boot { .. } | Excl | Heal { .. }),
                A::GrantSecurityClasses { .. },
            )
            | (
                C | P(Idle | Incl { .. } | Grant { .. } | Boot { .. } | Excl | Heal { .. }),
                A::EnterDskPin { .. },
            )
            | (
                C | P(Idle | Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. } | Heal { .. }),
                A::StopExclusion,
            )
            | (
                C | P(Idle | Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. } | Excl),
                A::StopRebuildingRoutes,
            ) => {
                return Err(ControllerError::IllegalTransition {
                    phase: self.phase.as_public().phase(),
                    action: action_name,
                });
            }
        };
        Ok(transition)
    }

    /// Moves to the planned state once its command is on the wire.
    ///
    /// Returns the commit's [`Undo`] and the command, so a refused command can be undone
    /// with [`InclusionSession::rollback`] and an accepted one retired with
    /// [`InclusionSession::confirm`].
    pub fn commit(&mut self, transition: Transition) -> (Undo, ControllerCommand) {
        let parent_revision = self.revision;
        let previous_last = self.last.clone();
        let previous = std::mem::replace(&mut self.phase, transition.next);
        if let Some(outcome) = transition.outcome {
            self.last = Some(outcome);
        }
        let revision = self.alloc_revision();
        self.revision = revision;
        let committed = self.phase.clone();
        let committed_last = self.last.clone();
        self.pending.push(PendingCommit {
            revision,
            parent_revision,
            inclusion_ends: self.inclusion_ends,
            previous,
            previous_last,
            committed: committed.clone(),
            committed_last: committed_last.clone(),
            status: CommitStatus::InFlight,
        });
        let undo = Undo {
            session_id: self.session_id,
            revision,
            committed,
            committed_last,
        };
        (undo, transition.command)
    }

    /// Marks a committed command as accepted by the server, retiring its undo record and
    /// any older unconfirmed ancestors it supersedes. Returns `true` when `undo` matched an
    /// in-flight commit on this session.
    pub fn confirm(&mut self, undo: Undo) -> bool {
        let Some(idx) = self.find_in_flight(&undo) else {
            return false;
        };
        self.pending.drain(..=idx);
        true
    }

    /// Undoes a commit whose command the server refused: the phase and the last outcome
    /// both go back to what they were.
    ///
    /// Nothing is undone when `undo` belongs to a different session, was already confirmed
    /// or refused, or was superseded by a reset or state-changing server event (even if the
    /// session later returned to an identical phase and outcome).
    ///
    /// Overlapping in-flight commits preserve ancestry in either refusal order: rolling back
    /// the newest commit restores its parent revision so an older still-pending commit can
    /// still be undone, and refusing an older commit while a newer commit is still in flight
    /// records the refusal (returning `false` while the newer commit owns the phase) so both
    /// unwind together if the newer commit is also refused.
    ///
    /// If a terminal inclusion event arrived while a non-inclusion operation was pending,
    /// rolling back returns to plain idle instead of resurrecting a cancelled bootstrap, and
    /// a refused stop never resurrects an inclusion that already ended. Returns `true` when
    /// the session's current state was rolled back.
    pub fn rollback(&mut self, undo: Undo) -> bool {
        let Some(idx) = self.find_in_flight(&undo) else {
            return false;
        };
        self.pending[idx].status = CommitStatus::Refused;
        if idx + 1 != self.pending.len() {
            return false;
        }
        let mut rolled_back = false;
        while self
            .pending
            .last()
            .is_some_and(|entry| entry.status == CommitStatus::Refused)
        {
            let Some(entry) = self.pending.pop() else {
                break;
            };
            match restore_step(entry, self.inclusion_ends) {
                RestoreStep::Exact {
                    parent_revision,
                    phase,
                    last,
                } => {
                    self.phase = phase;
                    self.last = last;
                    self.revision = parent_revision;
                    rolled_back = true;
                }
                RestoreStep::ClearedToIdle { last } => {
                    self.phase = SessionPhase::Published(InclusionSessionState::Idle);
                    self.last = last;
                    self.invalidate_pending();
                    rolled_back = true;
                    break;
                }
                RestoreStep::KeepCurrent => {
                    self.invalidate_pending();
                    break;
                }
            }
        }
        rolled_back
    }

    /// Forgets any operation in progress (the connection ended).
    pub fn reset(&mut self) {
        self.phase = SessionPhase::Published(InclusionSessionState::Idle);
        self.invalidate_pending();
    }

    /// Applies a server event. Returns `true` when the published status changed.
    ///
    /// The server is authoritative about which mode the controller is in, so an
    /// `inclusion started` while idle (another tool started it) is followed.
    ///
    /// A prompt (`grant security classes`, `validate dsk and enter pin`) means the server
    /// is waiting for an answer, and an unanswered prompt lets the device join with less
    /// security. So a prompt is followed while including and also while idle: that covers a
    /// reconnect in the middle of a bootstrap and a stop sent after the device was found.
    /// The one exception is a prompt that arrives after this session cancelled the
    /// bootstrap; that one is stale. Prompts never interrupt an exclusion or a route
    /// rebuild.
    pub fn on_event(&mut self, event: &ControllerEvent) -> bool {
        if inclusion_progress(event) == InclusionProgress::Ended {
            self.inclusion_ends = self.inclusion_ends.wrapping_add(1);
        }
        let Some((next_phase, next_outcome)) = step_event(&self.phase, event) else {
            return false;
        };
        let phase_changed = self.phase != next_phase;
        let state_changed = self.phase.as_public() != next_phase.as_public();
        let last_changed = next_outcome
            .as_ref()
            .is_some_and(|outcome| self.last.as_ref() != Some(outcome));
        self.phase = next_phase;
        if let Some(outcome) = next_outcome {
            self.last = Some(outcome);
        }
        if phase_changed || last_changed {
            self.invalidate_pending();
        }
        state_changed || last_changed
    }
}

/// Outcome of unwinding one refused commit against the session's terminal-inclusion count.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RestoreStep {
    /// Restore the exact parent snapshot and keep unwinding any already-refused ancestor.
    Exact {
        parent_revision: u64,
        phase: SessionPhase,
        last: Option<ControllerOutcome>,
    },
    /// A terminal inclusion event ended a prior cancelled bootstrap while a later operation
    /// was pending; return to plain idle and drop older ancestors.
    ClearedToIdle { last: Option<ControllerOutcome> },
    /// A terminal inclusion event ended the prior inclusion; do not resurrect it, and drop
    /// older ancestors.
    KeepCurrent,
}

/// Pure, exhaustive check deciding how a refused commit restores its predecessor.
fn restore_step(entry: PendingCommit, inclusion_ends: u64) -> RestoreStep {
    if inclusion_ends == entry.inclusion_ends {
        return RestoreStep::Exact {
            parent_revision: entry.parent_revision,
            phase: entry.previous,
            last: entry.previous_last,
        };
    }
    match entry.previous {
        SessionPhase::CancelledBootstrap => RestoreStep::ClearedToIdle {
            last: entry.previous_last,
        },
        SessionPhase::Published(
            InclusionSessionState::Including { .. }
            | InclusionSessionState::AwaitingGrant { .. }
            | InclusionSessionState::AwaitingDskPin { .. }
            | InclusionSessionState::Bootstrapping { .. },
        ) => RestoreStep::KeepCurrent,
        phase @ SessionPhase::Published(
            InclusionSessionState::Idle
            | InclusionSessionState::Excluding
            | InclusionSessionState::Healing { .. },
        ) => RestoreStep::Exact {
            parent_revision: entry.parent_revision,
            phase,
            last: entry.previous_last,
        },
    }
}

/// Whether a server event terminates an inclusion or cancelled S2 bootstrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InclusionProgress {
    Ended,
    Unchanged,
}

/// Pure, exhaustive check for terminal inclusion events, used so `rollback` does not
/// resurrect a cancelled or finished inclusion when another operation masked the event.
fn inclusion_progress(event: &ControllerEvent) -> InclusionProgress {
    match event {
        ControllerEvent::InclusionFailed | ControllerEvent::NodeAdded { .. } => {
            InclusionProgress::Ended
        }
        ControllerEvent::InclusionStarted { .. }
        | ControllerEvent::InclusionStopped
        | ControllerEvent::NodeFound
        | ControllerEvent::GrantSecurityClasses { .. }
        | ControllerEvent::ValidateDskAndEnterPin { .. }
        | ControllerEvent::NodeReady { .. }
        | ControllerEvent::NodeRemoved { .. }
        | ControllerEvent::ExclusionStarted
        | ControllerEvent::ExclusionStopped
        | ControllerEvent::ExclusionFailed
        | ControllerEvent::RebuildRoutesProgress { .. }
        | ControllerEvent::RebuildRoutesDone { .. } => InclusionProgress::Unchanged,
    }
}

/// Pure, exhaustive `(phase, event)` transition table for server events.
///
/// Returns `None` when the event leaves both the internal phase and last outcome unchanged.
fn step_event(
    phase: &SessionPhase,
    event: &ControllerEvent,
) -> Option<(SessionPhase, Option<ControllerOutcome>)> {
    use ControllerEvent as E;
    use ControllerOutcome as O;
    use InclusionSessionState::{
        AwaitingDskPin as Pin, AwaitingGrant as Grant, Bootstrapping as Boot, Excluding as Excl,
        Healing as Heal, Idle, Including as Incl,
    };
    use SessionPhase::{CancelledBootstrap as C, Published as P};

    let go = |next| Some((next, None));
    let done = |next, outcome| Some((next, Some(outcome)));

    match (phase, event) {
        (P(Idle) | C, E::InclusionStarted { strategy }) => go(P(Incl {
            strategy: strategy.unwrap_or_default(),
        })),
        // The controller also leaves inclusion mode once a device is found; only a stop with
        // no device in hand ends the session.
        (P(Incl { .. }), E::InclusionStopped) => done(P(Idle), O::InclusionStopped),
        (P(Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. }), E::InclusionFailed) => {
            done(P(Idle), O::InclusionFailed)
        }
        // The cancelled bootstrap is over once the server reports how the inclusion ended;
        // keep the recorded `InclusionStopped` outcome and published `Idle` phase unchanged.
        (C, E::InclusionFailed) => go(P(Idle)),
        (P(Incl { strategy }), E::NodeFound) => go(P(Boot {
            strategy: *strategy,
        })),
        (
            P(
                Incl { strategy }
                | Grant { strategy, .. }
                | Pin { strategy, .. }
                | Boot { strategy },
            ),
            E::GrantSecurityClasses {
                requested_classes,
                client_side_auth,
            },
        ) => go(P(Grant {
            strategy: *strategy,
            requested_classes: requested_classes.clone(),
            client_side_auth: *client_side_auth,
        })),
        (
            P(Idle),
            E::GrantSecurityClasses {
                requested_classes,
                client_side_auth,
            },
        ) => go(P(Grant {
            strategy: InclusionStrategy::Default,
            requested_classes: requested_classes.clone(),
            client_side_auth: *client_side_auth,
        })),
        (
            P(
                Incl { strategy }
                | Grant { strategy, .. }
                | Pin { strategy, .. }
                | Boot { strategy },
            ),
            E::ValidateDskAndEnterPin { partial_dsk },
        ) => go(P(Pin {
            strategy: *strategy,
            partial_dsk: partial_dsk.clone(),
        })),
        (P(Idle), E::ValidateDskAndEnterPin { partial_dsk }) => go(P(Pin {
            strategy: InclusionStrategy::Default,
            partial_dsk: partial_dsk.clone(),
        })),
        (
            C | P(Idle | Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. }),
            E::NodeAdded { node, low_security },
        ) => done(
            P(Idle),
            O::NodeAdded {
                node_id: node.node_id,
                low_security: *low_security,
            },
        ),
        (P(Idle | Excl), E::NodeRemoved { node_id }) => {
            done(P(Idle), O::NodeRemoved { node_id: *node_id })
        }
        (C, E::NodeRemoved { node_id }) => done(C, O::NodeRemoved { node_id: *node_id }),
        (P(Idle) | C, E::ExclusionStarted) => go(P(Excl)),
        (P(Excl), E::ExclusionStopped) => done(P(Idle), O::ExclusionStopped),
        (P(Excl), E::ExclusionFailed) => done(P(Idle), O::ExclusionFailed),
        (C | P(Idle | Heal { .. }), E::RebuildRoutesProgress { progress }) => go(P(Heal {
            progress: progress.clone(),
        })),
        (P(Idle | Heal { .. }), E::RebuildRoutesDone { result }) => done(
            P(Idle),
            O::RoutesRebuilt {
                result: result.clone(),
            },
        ),
        (C, E::RebuildRoutesDone { result }) => done(
            C,
            O::RoutesRebuilt {
                result: result.clone(),
            },
        ),
        // Stale, irrelevant, or non-interrupting events.
        (
            P(Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. } | Excl | Heal { .. }),
            E::InclusionStarted { .. } | E::ExclusionStarted,
        )
        | (
            C | P(Idle | Grant { .. } | Pin { .. } | Boot { .. } | Excl | Heal { .. }),
            E::InclusionStopped | E::NodeFound,
        )
        | (P(Idle | Excl | Heal { .. }), E::InclusionFailed)
        | (
            C | P(Excl | Heal { .. }),
            E::GrantSecurityClasses { .. } | E::ValidateDskAndEnterPin { .. },
        )
        | (P(Excl | Heal { .. }), E::NodeAdded { .. })
        | (
            C
            | P(Idle | Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. } | Excl | Heal { .. }),
            E::NodeReady { .. },
        )
        | (
            P(Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. } | Heal { .. }),
            E::NodeRemoved { .. },
        )
        | (
            C | P(Idle | Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. } | Heal { .. }),
            E::ExclusionStopped | E::ExclusionFailed,
        )
        | (
            P(Incl { .. } | Grant { .. } | Pin { .. } | Boot { .. } | Excl),
            E::RebuildRoutesProgress { .. } | E::RebuildRoutesDone { .. },
        ) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use super::*;
    use crate::controller::{DskPin, PartialDsk, RouteRebuildStatus, SecurityClass};
    use crate::protocol::ZwaveNode;

    fn grant_prompt() -> ControllerEvent {
        ControllerEvent::GrantSecurityClasses {
            requested_classes: BTreeSet::from([
                SecurityClass::S2Unauthenticated,
                SecurityClass::S2AccessControl,
            ]),
            client_side_auth: false,
        }
    }

    fn pin_prompt() -> ControllerEvent {
        ControllerEvent::ValidateDskAndEnterPin {
            partial_dsk: PartialDsk::parse("-12345-23456-34567-45678-56789-01234-65535").unwrap(),
        }
    }

    fn node_added(node_id: u16, low_security: bool) -> ControllerEvent {
        ControllerEvent::NodeAdded {
            node: Box::new(ZwaveNode {
                node_id,
                ..Default::default()
            }),
            low_security,
        }
    }

    fn prompting(prompt: &ControllerEvent) -> InclusionSession {
        let mut session = InclusionSession::new();
        let begin = session
            .plan(ControllerAction::BeginInclusion {
                strategy: InclusionStrategy::SecurityS2,
                allow_weak_security: false,
            })
            .unwrap();
        session.commit(begin);
        assert!(session.on_event(prompt));
        session
    }

    fn cancelled_from(prompt: &ControllerEvent) -> (InclusionSession, Undo) {
        let mut session = prompting(prompt);
        let cancel = session.plan(ControllerAction::StopInclusion).unwrap();
        assert_eq!(cancel.command(), &ControllerCommand::CancelSecureBootstrap);
        assert_eq!(cancel.next(), &InclusionSessionState::Idle);
        let (undo, _) = session.commit(cancel);
        assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(undo.committed(), &InclusionSessionState::Idle);
        (session, undo)
    }

    #[test]
    fn rollback_of_refused_operation_preserves_cancelled_bootstrap() {
        for initial_prompt in [grant_prompt(), pin_prompt()] {
            let (mut session, _) = cancelled_from(&initial_prompt);
            assert_eq!(
                serde_json::to_value(session.status()).unwrap(),
                json!({ "phase": "idle", "last": { "kind": "inclusion_stopped" } })
            );

            for next_action in [
                ControllerAction::BeginInclusion {
                    strategy: InclusionStrategy::SecurityS2,
                    allow_weak_security: false,
                },
                ControllerAction::BeginExclusion,
                ControllerAction::BeginRebuildingRoutes {
                    include_sleeping: false,
                },
            ] {
                let planned = session.plan(next_action).unwrap();
                let (undo, _) = session.commit(planned);
                assert_ne!(session.phase, SessionPhase::CancelledBootstrap);

                // Server refuses the new operation while still aborting the prior bootstrap.
                assert!(session.rollback(undo));
                assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
                assert_eq!(session.state(), &InclusionSessionState::Idle);
                assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));

                // Late S2 prompts from the abandoned device must stay ignored.
                assert!(!session.on_event(&grant_prompt()));
                assert!(!session.on_event(&pin_prompt()));
                assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
                assert_eq!(session.state(), &InclusionSessionState::Idle);
            }

            // Once the server finishes aborting, a new prompt is followed again.
            assert!(!session.on_event(&ControllerEvent::InclusionFailed));
            assert_eq!(
                session.phase,
                SessionPhase::Published(InclusionSessionState::Idle)
            );
            assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
            assert!(session.on_event(&grant_prompt()));
            assert_eq!(session.state().phase(), "awaiting_grant");
        }
    }

    #[test]
    fn terminal_event_during_refused_operation_clears_cancelled_bootstrap() {
        let actions = [
            ControllerAction::BeginExclusion,
            ControllerAction::BeginRebuildingRoutes {
                include_sleeping: false,
            },
        ];
        let terminals = [
            (
                ControllerEvent::InclusionFailed,
                false,
                ControllerOutcome::InclusionStopped,
            ),
            (
                node_added(15, true),
                true,
                ControllerOutcome::NodeAdded {
                    node_id: 15,
                    low_security: true,
                },
            ),
        ];
        let fresh_prompts = [
            (grant_prompt(), "awaiting_grant"),
            (pin_prompt(), "awaiting_dsk_pin"),
        ];

        for initial_prompt in [grant_prompt(), pin_prompt()] {
            for next_action in &actions {
                for (terminal, changes_when_idle, outcome_when_idle) in &terminals {
                    for (fresh_prompt, expected_phase) in &fresh_prompts {
                        // Ordering 1: terminal event arrives while the begin is pending,
                        // before the server refuses the begin.
                        let (mut session, cancel_undo) = cancelled_from(&initial_prompt);
                        let planned = session.plan(next_action.clone()).unwrap();
                        let (begin_undo, _) = session.commit(planned);
                        let active = session.state().clone();

                        assert!(!session.on_event(terminal));
                        assert_eq!(session.state(), &active);

                        assert!(session.rollback(begin_undo));
                        assert_eq!(
                            session.phase,
                            SessionPhase::Published(InclusionSessionState::Idle)
                        );
                        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
                        assert!(!session.rollback(cancel_undo));

                        assert!(session.on_event(fresh_prompt));
                        assert_eq!(session.state().phase(), *expected_phase);

                        // Ordering 2: server refuses the begin first, then the terminal
                        // event arrives.
                        let (mut session, _) = cancelled_from(&initial_prompt);
                        let planned = session.plan(next_action.clone()).unwrap();
                        let (begin_undo, _) = session.commit(planned);

                        assert!(session.rollback(begin_undo));
                        assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
                        assert!(!session.on_event(fresh_prompt));

                        assert_eq!(session.on_event(terminal), *changes_when_idle);
                        assert_eq!(
                            session.phase,
                            SessionPhase::Published(InclusionSessionState::Idle)
                        );
                        assert_eq!(session.last(), Some(outcome_when_idle));

                        assert!(session.on_event(fresh_prompt));
                        assert_eq!(session.state().phase(), *expected_phase);
                    }
                }
            }
        }

        // A refused StopInclusion must not resurrect Bootstrapping after InclusionFailed.
        let mut session = InclusionSession::new();
        let begin = session
            .plan(ControllerAction::BeginInclusion {
                strategy: InclusionStrategy::Default,
                allow_weak_security: false,
            })
            .unwrap();
        session.commit(begin);
        assert!(session.on_event(&ControllerEvent::NodeFound));
        let stop = session.plan(ControllerAction::StopInclusion).unwrap();
        let (stop_undo, _) = session.commit(stop);
        assert!(!session.on_event(&ControllerEvent::InclusionFailed));
        assert!(!session.rollback(stop_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
    }

    #[test]
    fn rollback_rejects_stale_undo_with_identical_state_snapshot() {
        // Cancel device A (grant prompt), let A's inclusion end, receive a fresh prompt
        // for device B (PIN prompt), and cancel B. Both commits end at the identical
        // (CancelledBootstrap, InclusionStopped) snapshot.
        let (mut session, undo_a) = cancelled_from(&grant_prompt());
        let status_after_a = session.status();

        assert!(!session.on_event(&ControllerEvent::InclusionFailed));
        assert_eq!(
            session.phase,
            SessionPhase::Published(InclusionSessionState::Idle)
        );

        assert!(session.on_event(&pin_prompt()));
        let prompt_b = session.state().clone();
        assert_eq!(prompt_b.phase(), "awaiting_dsk_pin");

        let cancel_b = session.plan(ControllerAction::StopInclusion).unwrap();
        let (undo_b, _) = session.commit(cancel_b);
        assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
        assert_eq!(session.status(), status_after_a);
        assert_eq!(undo_a.committed(), undo_b.committed());

        // A delayed refusal or timeout for A must not restore A's abandoned grant prompt
        // over B's active cancellation.
        assert!(!session.rollback(undo_a));
        assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
        assert!(!session.on_event(&pin_prompt()));

        // B's own refusal still restores B's prompt, and a duplicate cannot replay it.
        let undo_b_dup = undo_b.clone();
        assert!(session.rollback(undo_b));
        assert_eq!(session.state(), &prompt_b);
        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
        assert!(!session.rollback(undo_b_dup));

        // Reset also invalidates an in-flight undo even when already in published Idle.
        let mut session = InclusionSession::new();
        let exclude = session.plan(ControllerAction::BeginExclusion).unwrap();
        session.commit(exclude);
        let stop = session.plan(ControllerAction::StopExclusion).unwrap();
        let (stop_undo, _) = session.commit(stop);
        assert_eq!(
            session.phase,
            SessionPhase::Published(InclusionSessionState::Idle)
        );
        session.reset();
        assert!(!session.rollback(stop_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::ExclusionStopped));
    }

    #[test]
    fn rollback_of_cancel_is_rejected_once_inclusion_ends() {
        // InclusionFailed clears CancelledBootstrap -> Idle without changing the published
        // status or outcome; a late refusal of CancelSecureBootstrap must not resurrect the
        // abandoned grant prompt.
        let (mut session, cancel_undo) = cancelled_from(&grant_prompt());
        assert!(!session.on_event(&ControllerEvent::InclusionFailed));
        assert_eq!(
            session.phase,
            SessionPhase::Published(InclusionSessionState::Idle)
        );
        assert!(!session.rollback(cancel_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));

        // NodeAdded likewise prevents rolling back to the abandoned PIN prompt.
        let (mut session, cancel_undo) = cancelled_from(&pin_prompt());
        assert!(session.on_event(&node_added(11, true)));
        assert_eq!(
            session.phase,
            SessionPhase::Published(InclusionSessionState::Idle)
        );
        assert!(!session.rollback(cancel_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(
            session.last(),
            Some(&ControllerOutcome::NodeAdded {
                node_id: 11,
                low_security: true,
            })
        );

        // With no intervening event, a refused cancel restores the PIN prompt verbatim.
        let (mut session, cancel_undo) = cancelled_from(&pin_prompt());
        assert!(session.rollback(cancel_undo));
        assert_eq!(session.state().phase(), "awaiting_dsk_pin");
        assert_eq!(session.last(), None);
        assert!(session.on_event(&grant_prompt()));
        assert_eq!(session.state().phase(), "awaiting_grant");
    }

    #[test]
    fn cancelled_bootstrap_clears_only_on_completion_new_operation_or_reset() {
        let (mut session, _) = cancelled_from(&grant_prompt());
        for ignored in [
            ControllerEvent::InclusionStopped,
            ControllerEvent::NodeFound,
            ControllerEvent::NodeReady {
                node: Box::new(ZwaveNode {
                    node_id: 3,
                    ..Default::default()
                }),
            },
            ControllerEvent::ExclusionStopped,
            ControllerEvent::ExclusionFailed,
        ] {
            assert!(!session.on_event(&ignored));
            assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
        }

        // Unrelated completion events update `last` without exposing stale S2 prompts.
        assert!(session.on_event(&ControllerEvent::NodeRemoved { node_id: 5 }));
        assert_eq!(
            session.last(),
            Some(&ControllerOutcome::NodeRemoved { node_id: 5 })
        );
        assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
        assert!(!session.on_event(&pin_prompt()));

        let result = BTreeMap::from([(2, RouteRebuildStatus::Done)]);
        assert!(session.on_event(&ControllerEvent::RebuildRoutesDone {
            result: result.clone(),
        }));
        assert_eq!(
            session.last(),
            Some(&ControllerOutcome::RoutesRebuilt { result })
        );
        assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
        assert!(!session.on_event(&grant_prompt()));

        // Server-started operations leave CancelledBootstrap and return to plain Idle when done.
        let (mut session, _) = cancelled_from(&grant_prompt());
        assert!(session.on_event(&ControllerEvent::InclusionStarted { strategy: None }));
        assert_eq!(
            session.state(),
            &InclusionSessionState::Including {
                strategy: InclusionStrategy::Default,
            }
        );

        let (mut session, _) = cancelled_from(&grant_prompt());
        assert!(session.on_event(&ControllerEvent::ExclusionStarted));
        assert_eq!(session.state(), &InclusionSessionState::Excluding);
        assert!(session.on_event(&ControllerEvent::ExclusionStopped));
        assert_eq!(
            session.phase,
            SessionPhase::Published(InclusionSessionState::Idle)
        );
        assert!(session.on_event(&pin_prompt()));

        let (mut session, _) = cancelled_from(&grant_prompt());
        let progress = BTreeMap::from([(4, RouteRebuildStatus::Pending)]);
        assert!(session.on_event(&ControllerEvent::RebuildRoutesProgress {
            progress: progress.clone(),
        }));
        assert_eq!(
            session.state(),
            &InclusionSessionState::Healing { progress }
        );
        assert!(session.on_event(&ControllerEvent::RebuildRoutesDone {
            result: BTreeMap::new(),
        }));
        assert_eq!(
            session.phase,
            SessionPhase::Published(InclusionSessionState::Idle)
        );

        // NodeAdded and reset() both return to plain Idle.
        let (mut session, _) = cancelled_from(&grant_prompt());
        assert!(session.on_event(&node_added(12, false)));
        assert!(session.on_event(&grant_prompt()));

        let (mut session, _) = cancelled_from(&grant_prompt());
        session.reset();
        assert_eq!(
            session.phase,
            SessionPhase::Published(InclusionSessionState::Idle)
        );
        assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
        assert!(session.on_event(&pin_prompt()));
    }

    #[test]
    fn cancelled_bootstrap_refuses_non_begin_actions_as_idle() {
        let (session, _) = cancelled_from(&grant_prompt());
        for action in [
            ControllerAction::StopInclusion,
            ControllerAction::StopExclusion,
            ControllerAction::StopRebuildingRoutes,
            ControllerAction::GrantSecurityClasses {
                classes: vec![SecurityClass::S2Unauthenticated],
                allow_downgrade: true,
            },
            ControllerAction::EnterDskPin {
                pin: DskPin::parse("12345").unwrap(),
            },
        ] {
            let name = action.name();
            assert_eq!(
                session.plan(action),
                Err(ControllerError::IllegalTransition {
                    phase: "idle",
                    action: name,
                })
            );
        }
        assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
    }

    #[test]
    fn stale_events_do_not_interrupt_excluding_or_healing() {
        let mut healing = InclusionSession::new();
        let rebuild = healing
            .plan(ControllerAction::BeginRebuildingRoutes {
                include_sleeping: false,
            })
            .unwrap();
        healing.commit(rebuild);
        let progress = BTreeMap::from([(2, RouteRebuildStatus::Pending)]);
        assert!(healing.on_event(&ControllerEvent::RebuildRoutesProgress {
            progress: progress.clone(),
        }));
        // Identical progress is not a published status change.
        assert!(!healing.on_event(&ControllerEvent::RebuildRoutesProgress {
            progress: progress.clone(),
        }));
        for stale in [
            grant_prompt(),
            pin_prompt(),
            ControllerEvent::InclusionStarted { strategy: None },
            ControllerEvent::InclusionFailed,
            node_added(9, false),
            ControllerEvent::NodeRemoved { node_id: 9 },
            ControllerEvent::ExclusionStarted,
        ] {
            assert!(!healing.on_event(&stale));
            assert_eq!(
                healing.state(),
                &InclusionSessionState::Healing {
                    progress: progress.clone(),
                }
            );
        }

        let mut excluding = InclusionSession::new();
        let exclude = excluding.plan(ControllerAction::BeginExclusion).unwrap();
        excluding.commit(exclude);
        for stale in [
            grant_prompt(),
            pin_prompt(),
            ControllerEvent::InclusionStarted { strategy: None },
            ControllerEvent::InclusionFailed,
            node_added(9, false),
            ControllerEvent::RebuildRoutesProgress {
                progress: progress.clone(),
            },
            ControllerEvent::RebuildRoutesDone {
                result: BTreeMap::new(),
            },
        ] {
            assert!(!excluding.on_event(&stale));
            assert_eq!(excluding.state(), &InclusionSessionState::Excluding);
        }
    }

    #[test]
    fn overlapping_refusals_restore_prompt_after_cancel_and_begin_in_both_orders() {
        let prompts = [
            (grant_prompt(), pin_prompt(), "awaiting_dsk_pin"),
            (pin_prompt(), grant_prompt(), "awaiting_grant"),
        ];
        let actions = [
            ControllerAction::BeginExclusion,
            ControllerAction::BeginRebuildingRoutes {
                include_sleeping: false,
            },
        ];

        for (initial_prompt, follow_up_prompt, follow_up_phase) in &prompts {
            let expected_prompt = prompting(initial_prompt).state().clone();
            for next_action in &actions {
                // Order 1 (LIFO): later begin refused first, then cancellation refused.
                let (mut session, cancel_undo) = cancelled_from(initial_prompt);
                let planned = session.plan(next_action.clone()).unwrap();
                let (begin_undo, _) = session.commit(planned);

                assert!(session.rollback(begin_undo));
                assert_eq!(session.phase, SessionPhase::CancelledBootstrap);
                assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));

                assert!(session.rollback(cancel_undo));
                assert_eq!(session.state(), &expected_prompt);
                assert_eq!(session.last(), None);
                assert!(session.pending.is_empty());

                assert!(session.on_event(follow_up_prompt));
                assert_eq!(session.state().phase(), *follow_up_phase);

                // Order 2 (FIFO): cancellation refused while begin is still in flight,
                // then begin refused; both must unwind back to the unanswered prompt.
                let (mut session, cancel_undo) = cancelled_from(initial_prompt);
                let planned = session.plan(next_action.clone()).unwrap();
                let (begin_undo, _) = session.commit(planned);
                let active = session.state().clone();

                let cancel_dup = cancel_undo.clone();
                assert!(!session.rollback(cancel_undo));
                assert!(!session.rollback(cancel_dup));
                assert_eq!(session.state(), &active);

                assert!(session.rollback(begin_undo));
                assert_eq!(session.state(), &expected_prompt);
                assert_eq!(session.last(), None);
                assert!(session.pending.is_empty());

                assert!(session.on_event(follow_up_prompt));
                assert_eq!(session.state().phase(), *follow_up_phase);

                // Order 2 with a terminal inclusion event arriving between the two
                // refusals: must return to plain idle without resurrecting the ended prompt
                // or staying stuck in the refused operation.
                for terminal in [ControllerEvent::InclusionFailed, node_added(19, false)] {
                    let (mut session, cancel_undo) = cancelled_from(initial_prompt);
                    let planned = session.plan(next_action.clone()).unwrap();
                    let (begin_undo, _) = session.commit(planned);

                    assert!(!session.rollback(cancel_undo));
                    assert!(!session.on_event(&terminal));
                    assert!(session.rollback(begin_undo));
                    assert_eq!(
                        session.phase,
                        SessionPhase::Published(InclusionSessionState::Idle)
                    );
                    assert_eq!(session.last(), Some(&ControllerOutcome::InclusionStopped));
                    assert!(session.pending.is_empty());

                    assert!(session.on_event(follow_up_prompt));
                    assert_eq!(session.state().phase(), *follow_up_phase);
                }
            }
        }

        // Restoring the parent revision must never reuse a rolled-back commit's revision.
        let (mut session, cancel_undo) = cancelled_from(&grant_prompt());
        let first = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (first_undo, _) = session.commit(first);
        let first_dup = first_undo.clone();
        assert!(session.rollback(first_undo));

        let second = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (second_undo, _) = session.commit(second);
        assert!(!session.rollback(first_dup));
        assert_eq!(session.state(), &InclusionSessionState::Excluding);
        assert!(session.rollback(second_undo));
        assert!(session.rollback(cancel_undo));
        assert_eq!(session.state().phase(), "awaiting_grant");
        assert_eq!(session.last(), None);
    }

    #[test]
    fn overlapping_refusals_of_begin_and_stop_exclusion_unwind_in_both_orders() {
        // Order 1 (LIFO): StopExclusion refused, then BeginExclusion refused.
        let mut session = InclusionSession::new();
        let begin = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (begin_undo, _) = session.commit(begin);
        let stop = session.plan(ControllerAction::StopExclusion).unwrap();
        let (stop_undo, _) = session.commit(stop);

        assert!(session.rollback(stop_undo));
        assert_eq!(session.state(), &InclusionSessionState::Excluding);
        assert_eq!(session.last(), None);
        assert!(session.rollback(begin_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), None);
        assert!(session.pending.is_empty());

        // Order 2 (FIFO): BeginExclusion refused, then StopExclusion refused.
        let mut session = InclusionSession::new();
        let begin = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (begin_undo, _) = session.commit(begin);
        let stop = session.plan(ControllerAction::StopExclusion).unwrap();
        let (stop_undo, _) = session.commit(stop);

        assert!(!session.rollback(begin_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::ExclusionStopped));
        assert!(session.rollback(stop_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), None);
        assert!(session.pending.is_empty());

        // Three-deep out-of-order refusal: oldest, newest, then middle.
        let mut session = InclusionSession::new();
        let begin = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (begin_undo, _) = session.commit(begin);
        let stop = session.plan(ControllerAction::StopExclusion).unwrap();
        let (stop_undo, _) = session.commit(stop);
        let rebuild = session
            .plan(ControllerAction::BeginRebuildingRoutes {
                include_sleeping: false,
            })
            .unwrap();
        let (rebuild_undo, _) = session.commit(rebuild);

        assert!(!session.rollback(begin_undo));
        assert!(session.rollback(rebuild_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::ExclusionStopped));
        assert!(session.rollback(stop_undo));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), None);
        assert!(session.pending.is_empty());

        // Confirming an ancestor retires it while leaving a newer command undoable.
        let mut session = InclusionSession::new();
        let begin = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (begin_undo, _) = session.commit(begin);
        let begin_dup = begin_undo.clone();
        let stop = session.plan(ControllerAction::StopExclusion).unwrap();
        let (stop_undo, _) = session.commit(stop);

        assert!(session.confirm(begin_undo));
        assert!(session.rollback(stop_undo));
        assert_eq!(session.state(), &InclusionSessionState::Excluding);
        assert!(!session.rollback(begin_dup));
        assert_eq!(session.state(), &InclusionSessionState::Excluding);
        assert!(session.pending.is_empty());

        // Confirming a descendant retires both it and an already-refused ancestor.
        let mut session = InclusionSession::new();
        let begin = session.plan(ControllerAction::BeginExclusion).unwrap();
        let (begin_undo, _) = session.commit(begin);
        let stop = session.plan(ControllerAction::StopExclusion).unwrap();
        let (stop_undo, _) = session.commit(stop);
        let stop_dup = stop_undo.clone();

        assert!(!session.rollback(begin_undo));
        assert!(session.confirm(stop_undo));
        assert!(!session.rollback(stop_dup));
        assert_eq!(session.state(), &InclusionSessionState::Idle);
        assert_eq!(session.last(), Some(&ControllerOutcome::ExclusionStopped));
        assert!(session.pending.is_empty());
    }

    #[test]
    fn rollback_and_confirm_reject_undo_from_another_session() {
        let mut a = InclusionSession::new();
        let exclude_a = a.plan(ControllerAction::BeginExclusion).unwrap();
        let (undo_a, _) = a.commit(exclude_a);

        // Different committed phase at the same revision.
        let mut b = InclusionSession::new();
        let rebuild_b = b
            .plan(ControllerAction::BeginRebuildingRoutes {
                include_sleeping: false,
            })
            .unwrap();
        let (undo_b, _) = b.commit(rebuild_b);
        let expected_healing = InclusionSessionState::Healing {
            progress: BTreeMap::new(),
        };
        assert!(!b.rollback(undo_a.clone()));
        assert!(!b.confirm(undo_a.clone()));
        assert_eq!(b.state(), &expected_healing);

        // Identical committed phase at the same revision on independent sessions.
        let mut c = InclusionSession::for_schema_version(MAX_SUPPORTED_SCHEMA_VERSION);
        let exclude_c = c.plan(ControllerAction::BeginExclusion).unwrap();
        let (undo_c, _) = c.commit(exclude_c);
        assert!(!c.rollback(undo_a.clone()));
        assert!(!c.confirm(undo_a.clone()));
        assert_eq!(c.state(), &InclusionSessionState::Excluding);

        let mut d = InclusionSession::resume(
            MAX_SUPPORTED_SCHEMA_VERSION,
            ControllerSnapshot {
                inclusion: ServerInclusionState::Idle,
                rebuilding_routes: false,
            },
        );
        let exclude_d = d.plan(ControllerAction::BeginExclusion).unwrap();
        let (undo_d, _) = d.commit(exclude_d);
        assert!(!d.rollback(undo_a.clone()));
        assert_eq!(d.state(), &InclusionSessionState::Excluding);

        // Each session still accepts its own undo record.
        assert!(a.rollback(undo_a));
        assert_eq!(a.state(), &InclusionSessionState::Idle);
        assert!(b.rollback(undo_b));
        assert_eq!(b.state(), &InclusionSessionState::Idle);
        assert!(c.rollback(undo_c));
        assert_eq!(c.state(), &InclusionSessionState::Idle);
        assert!(d.rollback(undo_d));
        assert_eq!(d.state(), &InclusionSessionState::Idle);

        // Independent sessions that receive different prompts and converge on the same
        // committed phase, outcome, and revision still reject each other's undo records.
        let mut grant_session = InclusionSession::new();
        let mut pin_session = InclusionSession::new();
        assert!(grant_session.on_event(&grant_prompt()));
        assert!(pin_session.on_event(&pin_prompt()));
        let grant_state = grant_session.state().clone();
        let pin_state = pin_session.state().clone();
        assert_ne!(grant_state, pin_state);

        let stop_grant = grant_session.plan(ControllerAction::StopInclusion).unwrap();
        let stop_pin = pin_session.plan(ControllerAction::StopInclusion).unwrap();
        let (grant_undo, _) = grant_session.commit(stop_grant);
        let (pin_undo, _) = pin_session.commit(stop_pin);

        assert_eq!(grant_session.revision, pin_session.revision);
        assert_eq!(grant_session.phase, SessionPhase::CancelledBootstrap);
        assert_eq!(pin_session.phase, SessionPhase::CancelledBootstrap);
        assert_eq!(grant_session.status(), pin_session.status());
        assert_eq!(grant_undo.committed(), pin_undo.committed());
        assert_ne!(grant_undo, pin_undo);

        assert!(!grant_session.rollback(pin_undo.clone()));
        assert!(!grant_session.confirm(pin_undo.clone()));
        assert!(!pin_session.rollback(grant_undo.clone()));
        assert!(!pin_session.confirm(grant_undo.clone()));
        assert_eq!(grant_session.phase, SessionPhase::CancelledBootstrap);
        assert_eq!(pin_session.phase, SessionPhase::CancelledBootstrap);
        assert_eq!(grant_session.pending.len(), 1);
        assert_eq!(pin_session.pending.len(), 1);

        assert!(grant_session.rollback(grant_undo));
        assert_eq!(grant_session.state(), &grant_state);
        assert_eq!(grant_session.last(), None);
        assert!(pin_session.rollback(pin_undo));
        assert_eq!(pin_session.state(), &pin_state);
        assert_eq!(pin_session.last(), None);
    }

    // Compile-time negative trait assertion: duplicating an `InclusionSession` would let
    // sibling branches share `session_id` and `Undo` identities, so re-deriving `Clone`
    // must fail to compile. The `u8` positive control ensures the probe is non-vacuous.
    struct CloneProbe<T>(std::marker::PhantomData<T>);
    trait NotClone {
        const IS_CLONE: bool = false;
    }
    impl<T> NotClone for CloneProbe<T> {}
    impl<T: Clone> CloneProbe<T> {
        const IS_CLONE: bool = true;
    }
    const _: () = assert!(CloneProbe::<u8>::IS_CLONE);
    const _: () = assert!(!CloneProbe::<InclusionSession>::IS_CLONE);
}
