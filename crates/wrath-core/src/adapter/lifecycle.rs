//! Sealed per-principal launch lifecycle state machine for [`super::Supervisor`].
//!
//! `LaunchState` is private to this module: `shutdown_tx` and `stop_fact` exist only
//! while a launch is `Running`, and every transition passes through the pure,
//! exhaustive [`SupervisedEntry::step`] function.

use std::collections::HashMap;
use std::sync::Arc;

use thiserror::Error;
use tokio::sync::watch;

use super::{AdapterStatus, ValidatedManifest};
use crate::grant::{PrincipalId, SandboxCapability};
use crate::path::{Path, ThingId};
use crate::schema::SchemaName;

/// Monotonic identifier distinguishing each launch of a supervised adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct LaunchId(u64);

impl LaunchId {
    pub(crate) const fn new(raw: u64) -> Self {
        Self(raw)
    }
}

/// Final lifecycle `Fact` emitted once immediately before a launch's grants are revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StopFact {
    pub(crate) thing: ThingId,
    pub(crate) path: Path,
    pub(crate) schema: SchemaName,
    pub(crate) value: serde_json::Value,
}

/// Terminal outcome recorded when a launch finishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LaunchOutcome {
    Stopped,
    Failed { message: String },
}

/// Sealed per-principal launch state. `shutdown_tx` and `stop_fact` exist only while live.
enum LaunchState {
    Running {
        shutdown_tx: watch::Sender<bool>,
        stop_fact: Option<StopFact>,
    },
    Finished {
        outcome: LaunchOutcome,
    },
}

/// One supervised launch stored in `Supervisor`.
pub(crate) struct SupervisedEntry {
    launch: LaunchId,
    manifest: Arc<ValidatedManifest>,
    effective_sandbox: Vec<SandboxCapability>,
    state: LaunchState,
}

/// Why [`super::AdapterHandle::wait_for_exit`] did not observe a processed exit.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ExitWaitError {
    /// The supervisor was already dropped before the monitor could process the exit.
    #[error("supervisor was dropped before processing adapter exit")]
    SupervisorDropped,
    /// The exit monitor stopped (for example, during runtime shutdown) before reporting exit.
    #[error("adapter exit monitor closed before processing exit")]
    MonitorClosed,
}

/// Explicit completion signal published by a launch's exit monitor task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitSignal {
    Processed,
    SupervisorDropped,
}

/// Input events driving [`SupervisedEntry::step`].
pub(crate) enum LaunchEvent {
    RegisterStopFact { launch: LaunchId, fact: StopFact },
    TaskExited { launch: LaunchId, outcome: LaunchOutcome },
    StopRequested,
    SupervisorDropped,
}

/// Side effects returned by [`SupervisedEntry::step`] for the imperative shell to execute.
///
/// Channel senders are always returned as effects so `step` never sends on or drops a
/// channel itself.
pub(crate) enum LaunchEffect {
    /// Send `true` to request cooperative shutdown and then drop the sender.
    SignalShutdown(watch::Sender<bool>),
    /// Drop the shutdown sender without calling `send`, avoiding blocking on a held
    /// `shutdown.borrow()` (after task exit or during supervisor destruction).
    CloseShutdown(watch::Sender<bool>),
    /// Executed at most once per launch: clear claims, revoke launch-owned routes,
    /// emit `stop_fact` (if any), revoke all grants, and unregister the principal.
    FinishPrincipal {
        launch: LaunchId,
        manifest: Arc<ValidatedManifest>,
        stop_fact: Option<StopFact>,
    },
    /// Remove this entry from the supervisor's table.
    RemoveEntry,
}

/// Shutdown-channel action deferred until after the supervisor releases `entries`.
pub(crate) enum ShutdownEffect {
    Signal(watch::Sender<bool>),
    Close(watch::Sender<bool>),
}

/// Why [`SupervisedEntry::step`] refused an event without changing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchReject {
    StaleLaunch,
    AlreadyFinished,
    StopFactAlreadyRegistered,
}

impl SupervisedEntry {
    pub(crate) fn new_running(
        launch: LaunchId,
        manifest: Arc<ValidatedManifest>,
        effective_sandbox: Vec<SandboxCapability>,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            launch,
            manifest,
            effective_sandbox,
            state: LaunchState::Running {
                shutdown_tx,
                stop_fact: None,
            },
        }
    }

    pub(crate) fn launch(&self) -> LaunchId {
        self.launch
    }

    pub(crate) fn manifest(&self) -> &ValidatedManifest {
        &self.manifest
    }

    pub(crate) fn effective_sandbox(&self) -> &[SandboxCapability] {
        &self.effective_sandbox
    }

    pub(crate) fn is_live_launch(&self, launch: LaunchId) -> bool {
        self.launch == launch && self.is_live()
    }

    pub(crate) fn is_live(&self) -> bool {
        match &self.state {
            LaunchState::Running { .. } => true,
            LaunchState::Finished { .. } => false,
        }
    }

    pub(crate) fn has_stop_fact(&self) -> bool {
        match &self.state {
            LaunchState::Running { stop_fact, .. } => stop_fact.is_some(),
            LaunchState::Finished { .. } => false,
        }
    }

    /// Read-only projection to the public wire enum.
    pub(crate) fn status(&self) -> AdapterStatus {
        match &self.state {
            LaunchState::Running { .. } => AdapterStatus::Running,
            LaunchState::Finished {
                outcome: LaunchOutcome::Stopped,
            } => AdapterStatus::Stopped,
            LaunchState::Finished {
                outcome: LaunchOutcome::Failed { message },
            } => AdapterStatus::Failed {
                message: message.clone(),
            },
        }
    }

    /// Pure, exhaustive transition (zero locks, zero I/O, zero channel sends/drops, zero clocks).
    pub(crate) fn step(
        mut self,
        event: LaunchEvent,
    ) -> (Self, Result<Vec<LaunchEffect>, LaunchReject>) {
        let (next_state, out) = match (self.state, event) {
            (
                LaunchState::Running {
                    shutdown_tx,
                    stop_fact: None,
                },
                LaunchEvent::RegisterStopFact { launch, fact },
            ) => {
                if launch != self.launch {
                    (
                        LaunchState::Running {
                            shutdown_tx,
                            stop_fact: None,
                        },
                        Err(LaunchReject::StaleLaunch),
                    )
                } else {
                    (
                        LaunchState::Running {
                            shutdown_tx,
                            stop_fact: Some(fact),
                        },
                        Ok(Vec::new()),
                    )
                }
            }
            (
                LaunchState::Running {
                    shutdown_tx,
                    stop_fact: Some(existing),
                },
                LaunchEvent::RegisterStopFact { launch, fact: _ },
            ) => {
                let err = if launch != self.launch {
                    LaunchReject::StaleLaunch
                } else {
                    LaunchReject::StopFactAlreadyRegistered
                };
                (
                    LaunchState::Running {
                        shutdown_tx,
                        stop_fact: Some(existing),
                    },
                    Err(err),
                )
            }
            (
                LaunchState::Running {
                    shutdown_tx,
                    stop_fact,
                },
                LaunchEvent::TaskExited { launch, outcome },
            ) => {
                if launch != self.launch {
                    (
                        LaunchState::Running {
                            shutdown_tx,
                            stop_fact,
                        },
                        Err(LaunchReject::StaleLaunch),
                    )
                } else {
                    let manifest = Arc::clone(&self.manifest);
                    (
                        LaunchState::Finished { outcome },
                        Ok(vec![
                            LaunchEffect::CloseShutdown(shutdown_tx),
                            LaunchEffect::FinishPrincipal {
                                launch: self.launch,
                                manifest,
                                stop_fact,
                            },
                        ]),
                    )
                }
            }
            (
                LaunchState::Running {
                    shutdown_tx,
                    stop_fact,
                },
                LaunchEvent::StopRequested,
            ) => {
                let manifest = Arc::clone(&self.manifest);
                (
                    LaunchState::Finished {
                        outcome: LaunchOutcome::Stopped,
                    },
                    Ok(vec![
                        LaunchEffect::SignalShutdown(shutdown_tx),
                        LaunchEffect::FinishPrincipal {
                            launch: self.launch,
                            manifest,
                            stop_fact,
                        },
                        LaunchEffect::RemoveEntry,
                    ]),
                )
            }
            (
                LaunchState::Running {
                    shutdown_tx,
                    stop_fact,
                },
                LaunchEvent::SupervisorDropped,
            ) => {
                let manifest = Arc::clone(&self.manifest);
                (
                    LaunchState::Finished {
                        outcome: LaunchOutcome::Stopped,
                    },
                    Ok(vec![
                        LaunchEffect::CloseShutdown(shutdown_tx),
                        LaunchEffect::FinishPrincipal {
                            launch: self.launch,
                            manifest,
                            stop_fact,
                        },
                        LaunchEffect::RemoveEntry,
                    ]),
                )
            }
            (
                LaunchState::Finished { outcome },
                LaunchEvent::RegisterStopFact { launch, fact: _ },
            ) => {
                let err = if launch != self.launch {
                    LaunchReject::StaleLaunch
                } else {
                    LaunchReject::AlreadyFinished
                };
                (LaunchState::Finished { outcome }, Err(err))
            }
            (
                LaunchState::Finished { outcome },
                LaunchEvent::TaskExited { launch, outcome: _ },
            ) => {
                let err = if launch != self.launch {
                    LaunchReject::StaleLaunch
                } else {
                    LaunchReject::AlreadyFinished
                };
                (LaunchState::Finished { outcome }, Err(err))
            }
            (
                LaunchState::Finished { outcome },
                LaunchEvent::StopRequested | LaunchEvent::SupervisorDropped,
            ) => {
                // Idempotent: remove without re-running FinishPrincipal or bumping GrantEpoch.
                (
                    LaunchState::Finished { outcome },
                    Ok(vec![LaunchEffect::RemoveEntry]),
                )
            }
        };
        self.state = next_state;
        (self, out)
    }
}

/// Steps one entry in `entries`, removing it when the transition emits [`LaunchEffect::RemoveEntry`].
pub(crate) fn step_entry(
    entries: &mut HashMap<PrincipalId, SupervisedEntry>,
    principal: &PrincipalId,
    event: LaunchEvent,
) -> Option<Result<Vec<LaunchEffect>, LaunchReject>> {
    let entry = entries.remove(principal)?;
    let (next, outcome) = entry.step(event);
    let remove = outcome
        .as_ref()
        .is_ok_and(|effects| effects.iter().any(|e| matches!(e, LaunchEffect::RemoveEntry)));
    if !remove {
        entries.insert(principal.clone(), next);
    }
    Some(outcome)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::adapter::AdapterManifest;
    use crate::grant::PrincipalKind;
    use crate::schema::SubscriberClass;

    fn sample_manifest() -> Arc<ValidatedManifest> {
        Arc::new(
            AdapterManifest {
                name: "demo".into(),
                version: "1".into(),
                principal: PrincipalId::new("/adapters/demo").unwrap(),
                principal_kind: PrincipalKind::Adapter,
                subscriber_class: SubscriberClass::Standard,
                owned_prefix: Path::new("/demo").unwrap(),
                is_policy_adapter: false,
                schemas_emitted: vec![],
                schemas_accepted: vec![],
                bus_grants: vec![],
                sandbox: vec![],
            }
            .validate_into()
            .unwrap(),
        )
    }

    fn sample_stop_fact(label: &str) -> StopFact {
        StopFact {
            thing: ThingId::mint(),
            path: Path::new("/demo/status").unwrap(),
            schema: SchemaName::parse("demo.status@1").unwrap(),
            value: json!({ "state": label }),
        }
    }

    #[test]
    fn register_stop_fact_guards_launch_and_duplicates() {
        let (tx, _rx) = watch::channel(false);
        let entry = SupervisedEntry::new_running(LaunchId::new(2), sample_manifest(), vec![], tx);
        assert!(entry.is_live());
        assert!(entry.is_live_launch(LaunchId::new(2)));
        assert!(!entry.is_live_launch(LaunchId::new(1)));
        assert!(!entry.has_stop_fact());
        assert_eq!(entry.status(), AdapterStatus::Running);

        let (entry, res) = entry.step(LaunchEvent::RegisterStopFact {
            launch: LaunchId::new(1),
            fact: sample_stop_fact("stale"),
        });
        assert_eq!(res.err(), Some(LaunchReject::StaleLaunch));
        assert!(!entry.has_stop_fact());

        let first = sample_stop_fact("stopped");
        let (entry, res) = entry.step(LaunchEvent::RegisterStopFact {
            launch: LaunchId::new(2),
            fact: first.clone(),
        });
        assert!(res.unwrap().is_empty());
        assert!(entry.has_stop_fact());

        let (entry, res) = entry.step(LaunchEvent::RegisterStopFact {
            launch: LaunchId::new(1),
            fact: sample_stop_fact("stale-2"),
        });
        assert_eq!(res.err(), Some(LaunchReject::StaleLaunch));

        let (entry, res) = entry.step(LaunchEvent::RegisterStopFact {
            launch: LaunchId::new(2),
            fact: sample_stop_fact("dup"),
        });
        assert_eq!(res.err(), Some(LaunchReject::StopFactAlreadyRegistered));

        let (_entry, res) = entry.step(LaunchEvent::StopRequested);
        let effects = res.unwrap();
        assert!(effects.iter().any(|e| matches!(
            e,
            LaunchEffect::FinishPrincipal { stop_fact: Some(f), .. } if f == &first
        )));
    }

    #[test]
    fn task_exit_is_pure_and_does_not_drop_channel_or_double_finish() {
        let (tx, rx) = watch::channel(false);
        let entry = SupervisedEntry::new_running(LaunchId::new(5), sample_manifest(), vec![], tx);

        // Stale exit is ignored and keeps the launch live.
        let (entry, res) = entry.step(LaunchEvent::TaskExited {
            launch: LaunchId::new(4),
            outcome: LaunchOutcome::Stopped,
        });
        assert_eq!(res.err(), Some(LaunchReject::StaleLaunch));
        assert!(entry.is_live_launch(LaunchId::new(5)));

        // Current exit returns CloseShutdown + FinishPrincipal without dropping the sender yet.
        let (entry, res) = entry.step(LaunchEvent::TaskExited {
            launch: LaunchId::new(5),
            outcome: LaunchOutcome::Failed {
                message: "boom".into(),
            },
        });
        let effects = res.unwrap();
        assert!(!entry.is_live());
        assert!(!entry.is_live_launch(LaunchId::new(5)));
        assert_eq!(
            entry.status(),
            AdapterStatus::Failed {
                message: "boom".into()
            }
        );
        assert_eq!(effects.len(), 2);
        assert!(matches!(effects[0], LaunchEffect::CloseShutdown(_)));
        assert!(matches!(
            effects[1],
            LaunchEffect::FinishPrincipal {
                stop_fact: None,
                ..
            }
        ));
        // Sender is still alive inside `effects[0]` until the shell drops it.
        assert!(rx.has_changed().is_ok());
        drop(effects);
        assert!(rx.has_changed().is_err());

        // Finished state rejects further registrations and exits.
        let (entry, res) = entry.step(LaunchEvent::RegisterStopFact {
            launch: LaunchId::new(4),
            fact: sample_stop_fact("stale"),
        });
        assert_eq!(res.err(), Some(LaunchReject::StaleLaunch));
        let (entry, res) = entry.step(LaunchEvent::RegisterStopFact {
            launch: LaunchId::new(5),
            fact: sample_stop_fact("late"),
        });
        assert_eq!(res.err(), Some(LaunchReject::AlreadyFinished));
        let (entry, res) = entry.step(LaunchEvent::TaskExited {
            launch: LaunchId::new(4),
            outcome: LaunchOutcome::Stopped,
        });
        assert_eq!(res.err(), Some(LaunchReject::StaleLaunch));
        let (entry, res) = entry.step(LaunchEvent::TaskExited {
            launch: LaunchId::new(5),
            outcome: LaunchOutcome::Stopped,
        });
        assert_eq!(res.err(), Some(LaunchReject::AlreadyFinished));

        // StopRequested on Finished removes the entry without re-emitting FinishPrincipal.
        let (_entry, res) = entry.step(LaunchEvent::StopRequested);
        let effects = res.unwrap();
        assert_eq!(effects.len(), 1);
        assert!(matches!(effects[0], LaunchEffect::RemoveEntry));
    }

    #[test]
    fn stop_requested_does_not_signal_channel_inside_step() {
        let (tx, rx) = watch::channel(false);
        let entry = SupervisedEntry::new_running(LaunchId::new(1), sample_manifest(), vec![], tx);

        let (entry, res) = entry.step(LaunchEvent::StopRequested);
        let effects = res.unwrap();
        assert_eq!(entry.status(), AdapterStatus::Stopped);
        assert_eq!(effects.len(), 3);
        assert!(matches!(effects[0], LaunchEffect::SignalShutdown(_)));
        assert!(matches!(effects[1], LaunchEffect::FinishPrincipal { .. }));
        assert!(matches!(effects[2], LaunchEffect::RemoveEntry));
        assert!(!*rx.borrow());
        assert!(rx.has_changed().is_ok());
    }

    #[test]
    fn supervisor_dropped_closes_without_signaling_and_is_idempotent() {
        let (tx, rx) = watch::channel(false);
        let entry = SupervisedEntry::new_running(LaunchId::new(1), sample_manifest(), vec![], tx);

        let (entry, res) = entry.step(LaunchEvent::SupervisorDropped);
        let effects = res.unwrap();
        assert_eq!(entry.status(), AdapterStatus::Stopped);
        assert_eq!(effects.len(), 3);
        assert!(matches!(effects[0], LaunchEffect::CloseShutdown(_)));
        assert!(matches!(effects[1], LaunchEffect::FinishPrincipal { .. }));
        assert!(matches!(effects[2], LaunchEffect::RemoveEntry));
        assert!(!*rx.borrow());
        assert!(rx.has_changed().is_ok());
        drop(effects);
        assert!(!*rx.borrow());
        assert!(rx.has_changed().is_err());

        let (_entry, res) = entry.step(LaunchEvent::SupervisorDropped);
        let effects = res.unwrap();
        assert_eq!(effects.len(), 1);
        assert!(matches!(effects[0], LaunchEffect::RemoveEntry));
    }
}
