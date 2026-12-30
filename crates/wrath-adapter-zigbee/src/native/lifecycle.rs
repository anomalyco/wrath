//! Sealed lifecycle state machine for the native Zigbee coordinator driver.
//!
//! Pure functional core: holds no locks, reads no clock, and performs no I/O.
//! Callers cannot construct or mutate the internal phase except through
//! [`DriverLifecycle::new`] and [`DriverLifecycle::step`].

use wrath_zigbee::ezsp::EzspVersion;

use super::adapter::{CoordinatorStatus, NetworkReadyInfo};
use super::vault_network::StoredNetwork;

/// EZSP protocol and stack version negotiated with the NCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NegotiatedVersion {
    pub(super) version: EzspVersion,
    pub(super) stack_type: u8,
    pub(super) stack_version: u16,
}

impl NegotiatedVersion {
    const fn into_ready(self, formed: bool) -> NetworkReadyInfo {
        NetworkReadyInfo {
            version: self.version,
            stack_type: self.stack_type,
            stack_version: self.stack_version,
            formed,
        }
    }
}

impl From<NetworkReadyInfo> for NegotiatedVersion {
    fn from(info: NetworkReadyInfo) -> Self {
        Self {
            version: info.version,
            stack_type: info.stack_type,
            stack_version: info.stack_version,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    NegotiatingVersion {
        persist_on_up: Option<StoredNetwork>,
    },
    AwaitingNetworkUp {
        ncp: NegotiatedVersion,
        persist_on_up: Option<StoredNetwork>,
    },
    PersistingNetwork {
        info: NetworkReadyInfo,
    },
    Ready(NetworkReadyInfo),
    Failed(String),
    Stopped,
}

/// Inputs that drive [`DriverLifecycle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DriverEvent {
    NcpVersion(NegotiatedVersion),
    NetworkUp { formed: bool },
    NetworkPersisted,
    NetworkDown,
    Fail(String),
    Shutdown,
}

/// Side effects requested by a [`DriverLifecycle::step`] transition.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DriverEffect {
    PersistNetwork(StoredNetwork),
    PublishStatus(CoordinatorStatus),
    MarkConnected,
    MarkNotConnected(String),
    FailPermit(String),
}

/// Sealed lifecycle tracker for one native Zigbee driver loop run.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct DriverLifecycle {
    state: State,
}

impl DriverLifecycle {
    /// Starts a new lifecycle awaiting EZSP version negotiation. `persist_on_up` is saved only
    /// if this run forms the network with it.
    #[must_use]
    pub(super) const fn new(persist_on_up: Option<StoredNetwork>) -> Self {
        Self {
            state: State::NegotiatingVersion { persist_on_up },
        }
    }

    /// Projects the current phase into the externally observable [`CoordinatorStatus`].
    #[must_use]
    pub(super) fn status(&self) -> CoordinatorStatus {
        match &self.state {
            State::NegotiatingVersion { .. }
            | State::AwaitingNetworkUp { .. }
            | State::PersistingNetwork { .. } => CoordinatorStatus::Starting,
            State::Ready(info) => CoordinatorStatus::Ready(*info),
            State::Failed(reason) => CoordinatorStatus::Failed(reason.clone()),
            State::Stopped => CoordinatorStatus::Stopped,
        }
    }

    /// Returns `true` once the lifecycle has reached a terminal phase (`Failed` or `Stopped`).
    #[must_use]
    pub(super) const fn is_terminal(&self) -> bool {
        matches!(self.state, State::Failed(_) | State::Stopped)
    }

    /// Returns `true` when the network is up and any initial network has been persisted.
    #[must_use]
    pub(super) const fn is_ready(&self) -> bool {
        matches!(self.state, State::Ready(_))
    }

    /// Advances the lifecycle by one event, returning the ordered effects for the shell to run.
    #[must_use]
    pub(super) fn step(&mut self, event: DriverEvent) -> Vec<DriverEffect> {
        let current = std::mem::replace(&mut self.state, State::Stopped);
        let (next, effects) = match (current, event) {
            (State::NegotiatingVersion { persist_on_up }, DriverEvent::NcpVersion(ncp)) => (
                State::AwaitingNetworkUp { ncp, persist_on_up },
                Vec::new(),
            ),
            (State::NegotiatingVersion { .. }, DriverEvent::NetworkUp { .. }) => {
                fail("network up before EZSP negotiation".to_string())
            }
            (
                state @ State::NegotiatingVersion { .. },
                DriverEvent::NetworkPersisted | DriverEvent::NetworkDown,
            ) => (state, Vec::new()),
            (State::NegotiatingVersion { .. }, DriverEvent::Fail(reason)) => fail(reason),
            (State::NegotiatingVersion { .. }, DriverEvent::Shutdown) => stop(),

            (
                State::AwaitingNetworkUp { persist_on_up, .. },
                DriverEvent::NcpVersion(ncp),
            ) => (
                State::AwaitingNetworkUp { ncp, persist_on_up },
                Vec::new(),
            ),
            (
                State::AwaitingNetworkUp {
                    ncp,
                    persist_on_up: Some(network),
                },
                DriverEvent::NetworkUp { formed: true },
            ) => (
                State::PersistingNetwork {
                    info: ncp.into_ready(true),
                },
                vec![DriverEffect::PersistNetwork(network)],
            ),
            // A resumed network runs on the NCP's own keys, so the unused initial network
            // is dropped here rather than saved as if it were the active one. The vault
            // keeps whatever it already held.
            (State::AwaitingNetworkUp { ncp, .. }, DriverEvent::NetworkUp { formed }) => {
                ready(ncp.into_ready(formed))
            }
            (
                state @ State::AwaitingNetworkUp { .. },
                DriverEvent::NetworkPersisted | DriverEvent::NetworkDown,
            ) => (state, Vec::new()),
            (State::AwaitingNetworkUp { .. }, DriverEvent::Fail(reason)) => fail(reason),
            (State::AwaitingNetworkUp { .. }, DriverEvent::Shutdown) => stop(),

            (
                state @ State::PersistingNetwork { .. },
                DriverEvent::NcpVersion(_) | DriverEvent::NetworkUp { .. },
            ) => (state, Vec::new()),
            (State::PersistingNetwork { info }, DriverEvent::NetworkPersisted) => ready(info),
            (State::PersistingNetwork { .. }, DriverEvent::NetworkDown) => {
                fail("Zigbee network went down before vault save completed".to_string())
            }
            (State::PersistingNetwork { .. }, DriverEvent::Fail(reason)) => fail(reason),
            (State::PersistingNetwork { .. }, DriverEvent::Shutdown) => stop(),

            (
                state @ State::Ready(_),
                DriverEvent::NcpVersion(_)
                | DriverEvent::NetworkUp { .. }
                | DriverEvent::NetworkPersisted,
            ) => (state, Vec::new()),
            (State::Ready(info), DriverEvent::NetworkDown) => (
                State::AwaitingNetworkUp {
                    ncp: NegotiatedVersion::from(info),
                    persist_on_up: None,
                },
                vec![
                    DriverEffect::PublishStatus(CoordinatorStatus::Starting),
                    DriverEffect::MarkNotConnected("The Zigbee network went down".to_string()),
                ],
            ),
            (State::Ready(_), DriverEvent::Fail(reason)) => fail(reason),
            (State::Ready(_), DriverEvent::Shutdown) => stop(),

            (
                state @ State::Failed(_),
                DriverEvent::NcpVersion(_)
                | DriverEvent::NetworkUp { .. }
                | DriverEvent::NetworkPersisted
                | DriverEvent::NetworkDown
                | DriverEvent::Fail(_)
                | DriverEvent::Shutdown,
            ) => (state, Vec::new()),

            (
                State::Stopped,
                DriverEvent::NcpVersion(_)
                | DriverEvent::NetworkUp { .. }
                | DriverEvent::NetworkPersisted
                | DriverEvent::NetworkDown
                | DriverEvent::Fail(_)
                | DriverEvent::Shutdown,
            ) => (State::Stopped, Vec::new()),
        };
        self.state = next;
        effects
    }
}

fn ready(info: NetworkReadyInfo) -> (State, Vec<DriverEffect>) {
    (
        State::Ready(info),
        vec![
            DriverEffect::PublishStatus(CoordinatorStatus::Ready(info)),
            DriverEffect::MarkConnected,
        ],
    )
}

fn fail(reason: String) -> (State, Vec<DriverEffect>) {
    (
        State::Failed(reason.clone()),
        vec![
            DriverEffect::PublishStatus(CoordinatorStatus::Failed(reason.clone())),
            DriverEffect::MarkNotConnected(reason.clone()),
            DriverEffect::FailPermit(reason),
        ],
    )
}

fn stop() -> (State, Vec<DriverEffect>) {
    (
        State::Stopped,
        vec![
            DriverEffect::PublishStatus(CoordinatorStatus::Stopped),
            DriverEffect::FailPermit("native Zigbee coordinator stopped".to_string()),
        ],
    )
}

#[cfg(test)]
mod tests {
    use wrath_zigbee::ids::{ExtendedPanId, LinkKey, NetworkKey, PanId, RadioChannel, TxPower};

    use super::*;

    fn sample_network() -> StoredNetwork {
        StoredNetwork::new(
            PanId::new(0x1A62).expect("pan"),
            ExtendedPanId::new([0xAA; 8]).expect("epan"),
            RadioChannel::new(15).expect("channel"),
            TxPower::new(5).expect("tx power"),
            NetworkKey::new([0x33; 16]).expect("net key"),
            LinkKey::zigbee_alliance_09(),
        )
    }

    fn ncp(raw: u8) -> NegotiatedVersion {
        NegotiatedVersion {
            version: EzspVersion::new(raw).expect("ezsp version"),
            stack_type: 2,
            stack_version: 0x7400,
        }
    }

    fn all_events() -> Vec<DriverEvent> {
        vec![
            DriverEvent::NcpVersion(ncp(13)),
            DriverEvent::NetworkUp { formed: true },
            DriverEvent::NetworkPersisted,
            DriverEvent::NetworkDown,
            DriverEvent::Fail("later failure".to_string()),
            DriverEvent::Shutdown,
        ]
    }

    #[test]
    fn persists_initial_network_before_entering_ready() {
        let mut fsm = DriverLifecycle::new(Some(sample_network()));
        assert_eq!(fsm.status(), CoordinatorStatus::Starting);
        assert!(!fsm.is_ready());
        assert!(!fsm.is_terminal());

        // Stale events before negotiation are ignored.
        assert!(fsm.step(DriverEvent::NetworkPersisted).is_empty());
        assert!(fsm.step(DriverEvent::NetworkDown).is_empty());

        // Negotiating (and updating) version keeps the pending network to persist.
        assert!(fsm.step(DriverEvent::NcpVersion(ncp(8))).is_empty());
        assert!(fsm.step(DriverEvent::NcpVersion(ncp(13))).is_empty());
        assert!(fsm.step(DriverEvent::NetworkPersisted).is_empty());
        assert!(fsm.step(DriverEvent::NetworkDown).is_empty());

        let effects = fsm.step(DriverEvent::NetworkUp { formed: true });
        assert_eq!(effects, vec![DriverEffect::PersistNetwork(sample_network())]);
        assert_eq!(fsm.status(), CoordinatorStatus::Starting);
        assert!(!fsm.is_ready());

        // Duplicate version/up events while persisting are ignored.
        assert!(fsm.step(DriverEvent::NcpVersion(ncp(14))).is_empty());
        assert!(fsm.step(DriverEvent::NetworkUp { formed: false }).is_empty());

        let expected = ncp(13).into_ready(true);
        let effects = fsm.step(DriverEvent::NetworkPersisted);
        assert_eq!(
            effects,
            vec![
                DriverEffect::PublishStatus(CoordinatorStatus::Ready(expected)),
                DriverEffect::MarkConnected,
            ]
        );
        assert_eq!(fsm.status(), CoordinatorStatus::Ready(expected));
        assert!(fsm.is_ready());
        assert!(!fsm.is_terminal());
    }

    #[test]
    fn resumed_network_never_persists_unused_initial_keys() {
        let mut fsm = DriverLifecycle::new(Some(sample_network()));
        assert!(fsm.step(DriverEvent::NcpVersion(ncp(13))).is_empty());

        let expected = ncp(13).into_ready(false);
        let ready = vec![
            DriverEffect::PublishStatus(CoordinatorStatus::Ready(expected)),
            DriverEffect::MarkConnected,
        ];
        assert_eq!(fsm.step(DriverEvent::NetworkUp { formed: false }), ready);
        assert!(fsm.is_ready());

        // Recovering from a network drop does not bring the unused keys back.
        let _ = fsm.step(DriverEvent::NetworkDown);
        assert_eq!(fsm.step(DriverEvent::NetworkUp { formed: false }), ready);
    }

    #[test]
    fn vault_save_failure_never_publishes_ready() {
        let mut fsm = DriverLifecycle::new(Some(sample_network()));
        assert!(fsm.step(DriverEvent::NcpVersion(ncp(13))).is_empty());
        let persist = fsm.step(DriverEvent::NetworkUp { formed: true });
        assert_eq!(persist, vec![DriverEffect::PersistNetwork(sample_network())]);

        let reason = "vault locked".to_string();
        let effects = fsm.step(DriverEvent::Fail(reason.clone()));
        assert_eq!(
            effects,
            vec![
                DriverEffect::PublishStatus(CoordinatorStatus::Failed(reason.clone())),
                DriverEffect::MarkNotConnected(reason.clone()),
                DriverEffect::FailPermit(reason.clone()),
            ]
        );
        assert_eq!(fsm.status(), CoordinatorStatus::Failed(reason));
        assert!(fsm.is_terminal());
        assert!(!fsm.is_ready());
    }

    #[test]
    fn network_down_while_persisting_fails_instead_of_dropping_keys() {
        let mut fsm = DriverLifecycle::new(Some(sample_network()));
        assert!(fsm.step(DriverEvent::NcpVersion(ncp(13))).is_empty());
        let _ = fsm.step(DriverEvent::NetworkUp { formed: true });

        let effects = fsm.step(DriverEvent::NetworkDown);
        assert!(matches!(
            effects.first(),
            Some(DriverEffect::PublishStatus(CoordinatorStatus::Failed(_)))
        ));
        assert!(fsm.is_terminal());
    }

    #[test]
    fn network_up_before_version_negotiation_fails() {
        let mut fsm = DriverLifecycle::new(None);
        let effects = fsm.step(DriverEvent::NetworkUp { formed: false });
        let reason = "network up before EZSP negotiation".to_string();
        assert_eq!(
            effects,
            vec![
                DriverEffect::PublishStatus(CoordinatorStatus::Failed(reason.clone())),
                DriverEffect::MarkNotConnected(reason.clone()),
                DriverEffect::FailPermit(reason.clone()),
            ]
        );
        assert_eq!(fsm.status(), CoordinatorStatus::Failed(reason));
        assert!(fsm.is_terminal());
    }

    #[test]
    fn network_down_retains_version_and_does_not_repersist_on_recovery() {
        let mut fsm = DriverLifecycle::new(None);
        assert!(fsm.step(DriverEvent::NcpVersion(ncp(12))).is_empty());
        let first = ncp(12).into_ready(false);
        assert_eq!(
            fsm.step(DriverEvent::NetworkUp { formed: false }),
            vec![
                DriverEffect::PublishStatus(CoordinatorStatus::Ready(first)),
                DriverEffect::MarkConnected,
            ]
        );

        // Stale events while Ready are ignored.
        assert!(fsm.step(DriverEvent::NcpVersion(ncp(14))).is_empty());
        assert!(fsm.step(DriverEvent::NetworkUp { formed: true }).is_empty());
        assert!(fsm.step(DriverEvent::NetworkPersisted).is_empty());

        assert_eq!(
            fsm.step(DriverEvent::NetworkDown),
            vec![
                DriverEffect::PublishStatus(CoordinatorStatus::Starting),
                DriverEffect::MarkNotConnected("The Zigbee network went down".to_string()),
            ]
        );
        assert_eq!(fsm.status(), CoordinatorStatus::Starting);
        assert!(!fsm.is_ready());

        assert_eq!(
            fsm.step(DriverEvent::NetworkUp { formed: false }),
            vec![
                DriverEffect::PublishStatus(CoordinatorStatus::Ready(first)),
                DriverEffect::MarkConnected,
            ]
        );
        assert!(fsm.is_ready());
    }

    #[test]
    fn shutdown_from_every_active_phase_publishes_stopped_and_fails_permit() {
        let expected_effects = vec![
            DriverEffect::PublishStatus(CoordinatorStatus::Stopped),
            DriverEffect::FailPermit("native Zigbee coordinator stopped".to_string()),
        ];

        let negotiating = DriverLifecycle::new(None);

        let mut awaiting = DriverLifecycle::new(None);
        let _ = awaiting.step(DriverEvent::NcpVersion(ncp(13)));

        let mut persisting = DriverLifecycle::new(Some(sample_network()));
        let _ = persisting.step(DriverEvent::NcpVersion(ncp(13)));
        let _ = persisting.step(DriverEvent::NetworkUp { formed: true });

        let mut ready = DriverLifecycle::new(None);
        let _ = ready.step(DriverEvent::NcpVersion(ncp(13)));
        let _ = ready.step(DriverEvent::NetworkUp { formed: false });

        for mut fsm in [negotiating, awaiting, persisting, ready] {
            assert_eq!(fsm.step(DriverEvent::Shutdown), expected_effects);
            assert_eq!(fsm.status(), CoordinatorStatus::Stopped);
            assert!(fsm.is_terminal());
            assert!(!fsm.is_ready());
        }
    }

    #[test]
    fn terminal_phases_absorb_every_subsequent_event() {
        let mut failed = DriverLifecycle::new(None);
        let _ = failed.step(DriverEvent::Fail("boom".to_string()));
        for event in all_events() {
            assert!(failed.step(event).is_empty());
            assert_eq!(
                failed.status(),
                CoordinatorStatus::Failed("boom".to_string())
            );
        }

        let mut stopped = DriverLifecycle::new(None);
        let _ = stopped.step(DriverEvent::Shutdown);
        for event in all_events() {
            assert!(stopped.step(event).is_empty());
            assert_eq!(stopped.status(), CoordinatorStatus::Stopped);
        }
    }
}
