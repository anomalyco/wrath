//! Pure, sealed state machine for the global Pair-Setup lease and per-peer M1 cooldowns.
//!
//! Contains no locks, no I/O, and no clock reads: callers inject `now: Instant` into
//! [`PairLeaseMachine::step`]. A provisional grant can only advance to a full-TTL grant
//! on [`PairSetupOutcome::M3Verified`], so an unverified or malformed M3 (or a skipped-M3
//! M5) can never suppress the per-peer M1 cooldown.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::pairing::PairSetupOutcome;
use crate::tlv8::{TlvList, TlvTag};

use super::{
    DEFAULT_PAIR_SETUP_M1_LEASE_TTL, DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN,
    MAX_PAIR_SETUP_M1_PEER_COOLDOWN, MAX_PAIR_SETUP_PEER_ENTRIES,
};

/// Which Pair-Setup step an inbound `POST /pair-setup` body carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PairSetupRequestKind {
    /// `kTLVState_M1`: starts a fresh handshake and only earns a short provisional lease.
    M1,
    /// `kTLVState_M3`: proves possession of the setup code.
    M3,
    /// `kTLVState_M5`: the encrypted controller-info exchange.
    M5,
    /// Anything else, including an undecodable body: treated as a handshake start.
    Other,
}

impl PairSetupRequestKind {
    /// Classifies a `/pair-setup` request body by its `kTLVState` byte.
    ///
    /// An undecodable or state-less body is reported as [`PairSetupRequestKind::Other`], which is
    /// handled as conservatively as an M1.
    pub(super) fn from_body(body: &[u8]) -> Self {
        let state = TlvList::decode(body)
            .ok()
            .and_then(|tlv| tlv.require_u8(TlvTag::STATE).ok());
        match state {
            Some(0x01) => Self::M1,
            Some(0x03) => Self::M3,
            Some(0x05) => Self::M5,
            _ => Self::Other,
        }
    }

    /// `true` when this request may open a new handshake and therefore needs the global lease.
    pub(super) fn starts_handshake(self) -> bool {
        !matches!(self, Self::M3 | Self::M5)
    }
}

/// TTL and capacity bounds governing [`PairLeaseMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LeasePolicy {
    pub full_ttl: Duration,
    pub provisional_ttl: Duration,
    pub max_peer_entries: usize,
}

impl LeasePolicy {
    pub(super) fn from_full_ttl(full_ttl: Duration) -> Self {
        Self {
            full_ttl,
            provisional_ttl: full_ttl.min(DEFAULT_PAIR_SETUP_M1_LEASE_TTL),
            max_peer_entries: MAX_PAIR_SETUP_PEER_ENTRIES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantState {
    Free,
    /// Short-lived grant issued before SRP M3 has been verified.
    ///
    /// There is intentionally no "saw M3" variant: an incoming M3 never changes the grant
    /// until [`LeaseEvent::StepCompleted`] reports the verified [`PairSetupOutcome`].
    Provisional {
        owner: Uuid,
        peer: IpAddr,
        expires_at: Instant,
    },
    /// Full-TTL grant reachable only via [`PairSetupOutcome::M3Verified`].
    Extended {
        owner: Uuid,
        peer: IpAddr,
        expires_at: Instant,
    },
}

#[derive(Debug, Clone, Copy)]
struct PeerCooldown {
    until: Instant,
    strikes: u32,
}

/// Input event for [`PairLeaseMachine::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LeaseEvent {
    /// Admission gate before running `PairSetupState::handle`. Never advances to `Extended`.
    Acquire {
        owner: Uuid,
        peer: IpAddr,
        kind: PairSetupRequestKind,
    },
    /// Verified outcome after `PairSetupState::handle` returns.
    StepCompleted {
        owner: Uuid,
        outcome: PairSetupOutcome,
    },
    /// Connection closed or upgraded past plaintext; releases `owner`'s grant if still held.
    ConnectionDropped { owner: Uuid },
    /// Pairing window closed or reopened mid-handshake (admin action; never penalizes the peer).
    WindowClosed { owner: Uuid },
}

/// Result of applying a [`LeaseEvent`] to [`PairLeaseMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LeaseDecision {
    Granted,
    DeniedBusy,
    /// Applied a completion or release event for the current owner.
    Updated,
    /// Event came from a non-owner or after the grant was released/expired; grant and cooldown
    /// state are left unchanged, while a [`LeaseEvent::StepCompleted`] still reports the
    /// [`LeaseEffect`] of its already-completed outcome.
    IgnoredStale,
}

/// Side effect requested by a [`PairLeaseMachine::step`] transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LeaseEffect {
    None,
    ReportPairingLock,
    CloseWindowAndPublish,
}

/// Single source of truth mapping a verified [`PairSetupOutcome`] to the host effect required
/// after `PairSetupState::handle` returns, even when the lease expired while `handle` awaited.
fn outcome_effect(outcome: PairSetupOutcome) -> LeaseEffect {
    match outcome {
        PairSetupOutcome::M1Challenged
        | PairSetupOutcome::M1Rejected { .. }
        | PairSetupOutcome::M3Malformed
        | PairSetupOutcome::Aborted
        | PairSetupOutcome::M5Finished {
            newly_paired: false,
        } => LeaseEffect::None,
        PairSetupOutcome::M3WrongProof | PairSetupOutcome::M3Verified => {
            LeaseEffect::ReportPairingLock
        }
        PairSetupOutcome::M5Finished { newly_paired: true } => LeaseEffect::CloseWindowAndPublish,
    }
}

/// Sealed global Pair-Setup lease and per-peer-IP M1 cooldown state machine.
pub(super) struct PairLeaseMachine {
    policy: LeasePolicy,
    grant: GrantState,
    cooldowns: HashMap<IpAddr, PeerCooldown>,
}

impl PairLeaseMachine {
    pub(super) fn new(policy: LeasePolicy) -> Self {
        Self {
            policy,
            grant: GrantState::Free,
            cooldowns: HashMap::new(),
        }
    }

    /// Returns `true` while `peer` is inside an active unprogressed-M1 cooldown at `now`.
    pub(super) fn is_cooling_down(&self, peer: IpAddr, now: Instant) -> bool {
        self.cooldowns.get(&peer).is_some_and(|rec| now < rec.until)
    }

    /// Advances the lease machine for `event` at `now`.
    ///
    /// Expired cooldown records are pruned and any expired grant is retired first so an
    /// unprogressed M1 arms its peer's cooldown before `event` is evaluated.
    pub(super) fn step(&mut self, event: LeaseEvent, now: Instant) -> (LeaseDecision, LeaseEffect) {
        self.prune_cooldowns(now);
        self.retire_if_expired(now);

        match (self.grant, event) {
            (GrantState::Free, LeaseEvent::Acquire { owner, peer, kind }) => {
                if !kind.starts_handshake() || self.is_cooling_down(peer, now) {
                    return (LeaseDecision::DeniedBusy, LeaseEffect::None);
                }
                self.grant = GrantState::Provisional {
                    owner,
                    peer,
                    expires_at: now + self.policy.provisional_ttl,
                };
                (LeaseDecision::Granted, LeaseEffect::None)
            }
            (
                GrantState::Provisional {
                    owner: cur,
                    peer: cur_peer,
                    expires_at,
                }
                | GrantState::Extended {
                    owner: cur,
                    peer: cur_peer,
                    expires_at,
                },
                LeaseEvent::Acquire { owner, kind, .. },
            ) => {
                if cur != owner {
                    return (LeaseDecision::DeniedBusy, LeaseEffect::None);
                }
                match kind {
                    PairSetupRequestKind::M1 | PairSetupRequestKind::Other => {
                        // A fresh M1 on our own live grant replaces the SRP challenge and must
                        // earn its own M3 proof without pushing the deadline out.
                        self.grant = GrantState::Provisional {
                            owner: cur,
                            peer: cur_peer,
                            expires_at: expires_at.min(now + self.policy.provisional_ttl),
                        };
                        (LeaseDecision::Granted, LeaseEffect::None)
                    }
                    // M3/M5 do not change the grant on arrival; only `StepCompleted` does.
                    PairSetupRequestKind::M3 | PairSetupRequestKind::M5 => {
                        (LeaseDecision::Granted, LeaseEffect::None)
                    }
                }
            }
            (GrantState::Free, LeaseEvent::StepCompleted { outcome, .. }) => {
                (LeaseDecision::IgnoredStale, outcome_effect(outcome))
            }
            (
                GrantState::Provisional {
                    owner: cur, peer, ..
                },
                LeaseEvent::StepCompleted { owner, outcome },
            ) => {
                let effect = outcome_effect(outcome);
                if cur != owner {
                    return (LeaseDecision::IgnoredStale, effect);
                }
                match outcome {
                    PairSetupOutcome::M1Challenged => {}
                    PairSetupOutcome::M1Rejected { malformed } => {
                        self.grant = GrantState::Free;
                        if malformed {
                            self.arm_cooldown(peer, now);
                        }
                    }
                    PairSetupOutcome::M3Malformed | PairSetupOutcome::Aborted => {
                        self.grant = GrantState::Free;
                        self.arm_cooldown(peer, now);
                    }
                    PairSetupOutcome::M3WrongProof => {
                        // SetupAttempts backoff governs retry; do not mask Backoff with Busy.
                        self.grant = GrantState::Free;
                    }
                    PairSetupOutcome::M3Verified => {
                        self.grant = GrantState::Extended {
                            owner: cur,
                            peer,
                            expires_at: now + self.policy.full_ttl,
                        };
                        self.cooldowns.remove(&peer);
                    }
                    PairSetupOutcome::M5Finished { newly_paired } => {
                        self.grant = GrantState::Free;
                        if !newly_paired {
                            // An unverified provisional grant cannot escape cooldown via M5.
                            self.arm_cooldown(peer, now);
                        }
                    }
                }
                (LeaseDecision::Updated, effect)
            }
            (
                GrantState::Extended {
                    owner: cur,
                    peer,
                    expires_at,
                },
                LeaseEvent::StepCompleted { owner, outcome },
            ) => {
                let effect = outcome_effect(outcome);
                if cur != owner {
                    return (LeaseDecision::IgnoredStale, effect);
                }
                match outcome {
                    PairSetupOutcome::M1Challenged => {
                        // An unverified M1 challenge may only ever hold a provisional grant.
                        self.grant = GrantState::Provisional {
                            owner: cur,
                            peer,
                            expires_at: expires_at.min(now + self.policy.provisional_ttl),
                        };
                    }
                    PairSetupOutcome::M1Rejected { malformed } => {
                        self.grant = GrantState::Free;
                        if malformed {
                            self.arm_cooldown(peer, now);
                        }
                    }
                    PairSetupOutcome::M3Malformed | PairSetupOutcome::Aborted => {
                        self.grant = GrantState::Free;
                        self.arm_cooldown(peer, now);
                    }
                    PairSetupOutcome::M3WrongProof => {
                        self.grant = GrantState::Free;
                    }
                    PairSetupOutcome::M3Verified => {
                        self.grant = GrantState::Extended {
                            owner: cur,
                            peer,
                            expires_at: now + self.policy.full_ttl,
                        };
                        self.cooldowns.remove(&peer);
                    }
                    PairSetupOutcome::M5Finished { newly_paired: _ } => {
                        self.grant = GrantState::Free;
                    }
                }
                (LeaseDecision::Updated, effect)
            }
            (GrantState::Free, LeaseEvent::ConnectionDropped { .. }) => {
                (LeaseDecision::IgnoredStale, LeaseEffect::None)
            }
            (
                GrantState::Provisional {
                    owner: cur, peer, ..
                },
                LeaseEvent::ConnectionDropped { owner },
            ) => {
                if cur != owner {
                    return (LeaseDecision::IgnoredStale, LeaseEffect::None);
                }
                self.grant = GrantState::Free;
                self.arm_cooldown(peer, now);
                (LeaseDecision::Updated, LeaseEffect::None)
            }
            (GrantState::Extended { owner: cur, .. }, LeaseEvent::ConnectionDropped { owner }) => {
                if cur != owner {
                    return (LeaseDecision::IgnoredStale, LeaseEffect::None);
                }
                self.grant = GrantState::Free;
                (LeaseDecision::Updated, LeaseEffect::None)
            }
            (GrantState::Free, LeaseEvent::WindowClosed { .. }) => {
                (LeaseDecision::IgnoredStale, LeaseEffect::None)
            }
            (
                GrantState::Provisional { owner: cur, .. }
                | GrantState::Extended { owner: cur, .. },
                LeaseEvent::WindowClosed { owner },
            ) => {
                if cur != owner {
                    return (LeaseDecision::IgnoredStale, LeaseEffect::None);
                }
                self.grant = GrantState::Free;
                (LeaseDecision::Updated, LeaseEffect::None)
            }
        }
    }

    fn retire_if_expired(&mut self, now: Instant) {
        match self.grant {
            GrantState::Free => {}
            GrantState::Provisional {
                peer, expires_at, ..
            } => {
                if now >= expires_at {
                    self.grant = GrantState::Free;
                    self.arm_cooldown(peer, now);
                }
            }
            GrantState::Extended { expires_at, .. } => {
                if now >= expires_at {
                    self.grant = GrantState::Free;
                }
            }
        }
    }

    fn arm_cooldown(&mut self, peer: IpAddr, now: Instant) {
        let strikes = self
            .cooldowns
            .get(&peer)
            .map_or(1, |rec| rec.strikes.saturating_add(1));
        let cooldown = pair_setup_m1_cooldown_for(strikes);
        self.cooldowns.insert(
            peer,
            PeerCooldown {
                until: now + cooldown,
                strikes,
            },
        );
        if self.cooldowns.len() > self.policy.max_peer_entries {
            let oldest = self
                .cooldowns
                .iter()
                .min_by_key(|(_, rec)| rec.until)
                .map(|(ip, _)| *ip);
            if let Some(oldest) = oldest {
                self.cooldowns.remove(&oldest);
            }
        }
    }

    /// Drops cooldown records that have been expired for at least the maximum cooldown so a
    /// hostile peer's escalation counter is retained while it can still matter.
    fn prune_cooldowns(&mut self, now: Instant) {
        self.cooldowns.retain(|_, rec| {
            now.saturating_duration_since(rec.until) < MAX_PAIR_SETUP_M1_PEER_COOLDOWN
        });
    }
}

/// Computes the per-peer-IP M1 cooldown for the `strikes`-th unprogressed M1 from one peer.
///
/// Doubling (capped at [`MAX_PAIR_SETUP_M1_PEER_COOLDOWN`]) means a peer that needs no setup
/// code can delay a real controller for a bounded, ever-longer window instead of forever.
pub(super) fn pair_setup_m1_cooldown_for(strikes: u32) -> Duration {
    let shift = strikes.saturating_sub(1).min(4);
    DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN
        .saturating_mul(1u32 << shift)
        .min(MAX_PAIR_SETUP_M1_PEER_COOLDOWN)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn policy() -> LeasePolicy {
        LeasePolicy {
            full_ttl: Duration::from_secs(30),
            provisional_ttl: Duration::from_secs(5),
            max_peer_entries: 4,
        }
    }

    fn acquire(
        m: &mut PairLeaseMachine,
        owner: Uuid,
        peer: IpAddr,
        kind: PairSetupRequestKind,
        now: Instant,
    ) -> LeaseDecision {
        let (decision, effect) = m.step(LeaseEvent::Acquire { owner, peer, kind }, now);
        assert_eq!(effect, LeaseEffect::None);
        decision
    }

    #[test]
    fn malformed_m3_and_aborted_and_skipped_m5_arm_cooldown_after_m3_acquire() {
        for outcome in [
            PairSetupOutcome::M3Malformed,
            PairSetupOutcome::Aborted,
            PairSetupOutcome::M5Finished {
                newly_paired: false,
            },
        ] {
            let mut m = PairLeaseMachine::new(policy());
            let t0 = Instant::now();
            let owner = Uuid::now_v7();
            let peer = ip(1);

            assert_eq!(
                acquire(&mut m, owner, peer, PairSetupRequestKind::M1, t0),
                LeaseDecision::Granted
            );
            assert_eq!(
                m.step(
                    LeaseEvent::StepCompleted {
                        owner,
                        outcome: PairSetupOutcome::M1Challenged,
                    },
                    t0,
                ),
                (LeaseDecision::Updated, LeaseEffect::None)
            );
            // Merely acquiring for M3 must NOT suppress the cooldown.
            assert_eq!(
                acquire(
                    &mut m,
                    owner,
                    peer,
                    PairSetupRequestKind::M3,
                    t0 + Duration::from_millis(10)
                ),
                LeaseDecision::Granted
            );
            let t1 = t0 + Duration::from_millis(20);
            assert_eq!(
                m.step(LeaseEvent::StepCompleted { owner, outcome }, t1),
                (LeaseDecision::Updated, LeaseEffect::None),
                "outcome {outcome:?}"
            );
            assert!(m.is_cooling_down(peer, t1), "outcome {outcome:?}");
            assert_eq!(
                acquire(&mut m, Uuid::now_v7(), peer, PairSetupRequestKind::M1, t1),
                LeaseDecision::DeniedBusy,
                "outcome {outcome:?}"
            );
            // Another peer is unaffected.
            assert_eq!(
                acquire(&mut m, Uuid::now_v7(), ip(2), PairSetupRequestKind::M1, t1),
                LeaseDecision::Granted,
                "outcome {outcome:?}"
            );
        }
    }

    #[test]
    fn wrong_proof_m3_releases_without_cooldown_and_reports_lock() {
        let mut m = PairLeaseMachine::new(policy());
        let t0 = Instant::now();
        let owner = Uuid::now_v7();
        let peer = ip(1);

        assert_eq!(
            acquire(&mut m, owner, peer, PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
        assert_eq!(
            acquire(&mut m, owner, peer, PairSetupRequestKind::M3, t0),
            LeaseDecision::Granted
        );
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner,
                    outcome: PairSetupOutcome::M3WrongProof,
                },
                t0,
            ),
            (LeaseDecision::Updated, LeaseEffect::ReportPairingLock)
        );
        assert!(!m.is_cooling_down(peer, t0));
        assert_eq!(
            acquire(&mut m, owner, peer, PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
    }

    #[test]
    fn m1_rejected_arms_cooldown_only_when_malformed() {
        let mut m = PairLeaseMachine::new(policy());
        let t0 = Instant::now();
        let owner = Uuid::now_v7();

        assert_eq!(
            acquire(&mut m, owner, ip(1), PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner,
                    outcome: PairSetupOutcome::M1Rejected { malformed: false },
                },
                t0,
            ),
            (LeaseDecision::Updated, LeaseEffect::None)
        );
        assert!(!m.is_cooling_down(ip(1), t0));

        assert_eq!(
            acquire(&mut m, owner, ip(1), PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner,
                    outcome: PairSetupOutcome::M1Rejected { malformed: true },
                },
                t0,
            ),
            (LeaseDecision::Updated, LeaseEffect::None)
        );
        assert!(m.is_cooling_down(ip(1), t0));
    }

    #[test]
    fn stale_and_non_owner_events_are_ignored_and_cannot_clear_cooldown() {
        let mut m = PairLeaseMachine::new(policy());
        let t0 = Instant::now();
        let owner_a = Uuid::now_v7();
        let owner_b = Uuid::now_v7();

        // Events on Free are all IgnoredStale; StepCompleted still surfaces the effect of an
        // already-completed outcome so callers never reconstruct effects outside the machine.
        for (ev, expected_effect) in [
            (
                LeaseEvent::StepCompleted {
                    owner: owner_a,
                    outcome: PairSetupOutcome::M1Challenged,
                },
                LeaseEffect::None,
            ),
            (
                LeaseEvent::StepCompleted {
                    owner: owner_a,
                    outcome: PairSetupOutcome::M3Verified,
                },
                LeaseEffect::ReportPairingLock,
            ),
            (
                LeaseEvent::StepCompleted {
                    owner: owner_a,
                    outcome: PairSetupOutcome::M3WrongProof,
                },
                LeaseEffect::ReportPairingLock,
            ),
            (
                LeaseEvent::StepCompleted {
                    owner: owner_a,
                    outcome: PairSetupOutcome::M5Finished { newly_paired: true },
                },
                LeaseEffect::CloseWindowAndPublish,
            ),
            (
                LeaseEvent::StepCompleted {
                    owner: owner_a,
                    outcome: PairSetupOutcome::M5Finished {
                        newly_paired: false,
                    },
                },
                LeaseEffect::None,
            ),
            (
                LeaseEvent::ConnectionDropped { owner: owner_a },
                LeaseEffect::None,
            ),
            (
                LeaseEvent::WindowClosed { owner: owner_a },
                LeaseEffect::None,
            ),
        ] {
            assert_eq!(m.step(ev, t0), (LeaseDecision::IgnoredStale, expected_effect));
        }

        // Put ip(1) on cooldown, then let ip(2) hold a provisional grant.
        assert_eq!(
            acquire(&mut m, owner_a, ip(1), PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
        assert_eq!(
            m.step(LeaseEvent::ConnectionDropped { owner: owner_a }, t0),
            (LeaseDecision::Updated, LeaseEffect::None)
        );
        assert!(m.is_cooling_down(ip(1), t0));

        assert_eq!(
            acquire(&mut m, owner_b, ip(2), PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
        // Non-owner cannot extend, drop, or window-close owner_b's grant, nor clear ip(1)'s
        // cooldown, while still surfacing its already-completed StepCompleted effect.
        for (ev, expected_effect) in [
            (
                LeaseEvent::StepCompleted {
                    owner: owner_a,
                    outcome: PairSetupOutcome::M3Verified,
                },
                LeaseEffect::ReportPairingLock,
            ),
            (
                LeaseEvent::StepCompleted {
                    owner: owner_a,
                    outcome: PairSetupOutcome::M5Finished { newly_paired: true },
                },
                LeaseEffect::CloseWindowAndPublish,
            ),
            (
                LeaseEvent::ConnectionDropped { owner: owner_a },
                LeaseEffect::None,
            ),
            (
                LeaseEvent::WindowClosed { owner: owner_a },
                LeaseEffect::None,
            ),
        ] {
            assert_eq!(m.step(ev, t0), (LeaseDecision::IgnoredStale, expected_effect));
        }
        assert!(m.is_cooling_down(ip(1), t0));

        // Once owner_b's provisional grant expires, a late M3Verified is IgnoredStale and does
        // NOT clear the cooldown armed by expiry, yet still emits ReportPairingLock.
        let expired = t0 + Duration::from_secs(5);
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner: owner_b,
                    outcome: PairSetupOutcome::M3Verified,
                },
                expired,
            ),
            (LeaseDecision::IgnoredStale, LeaseEffect::ReportPairingLock)
        );
        assert!(m.is_cooling_down(ip(2), expired));
    }

    #[test]
    fn extended_grant_lifecycle_and_window_close_do_not_penalize_peer() {
        let mut m = PairLeaseMachine::new(policy());
        let t0 = Instant::now();
        let owner = Uuid::now_v7();
        let peer = ip(1);

        // WindowClosed on Provisional does not arm cooldown.
        assert_eq!(
            acquire(&mut m, owner, peer, PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
        assert_eq!(
            m.step(LeaseEvent::WindowClosed { owner }, t0),
            (LeaseDecision::Updated, LeaseEffect::None)
        );
        assert!(!m.is_cooling_down(peer, t0));

        // Extended grant dropped or expired does not arm cooldown.
        assert_eq!(
            acquire(&mut m, owner, peer, PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner,
                    outcome: PairSetupOutcome::M3Verified,
                },
                t0,
            ),
            (LeaseDecision::Updated, LeaseEffect::ReportPairingLock)
        );
        assert_eq!(
            m.step(LeaseEvent::ConnectionDropped { owner }, t0 + Duration::from_secs(1)),
            (LeaseDecision::Updated, LeaseEffect::None)
        );
        assert!(!m.is_cooling_down(peer, t0 + Duration::from_secs(1)));

        // Extended grant completing M5 with newly_paired=true requests CloseWindowAndPublish.
        assert_eq!(
            acquire(&mut m, owner, peer, PairSetupRequestKind::M1, t0 + Duration::from_secs(1)),
            LeaseDecision::Granted
        );
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner,
                    outcome: PairSetupOutcome::M3Verified,
                },
                t0 + Duration::from_secs(1),
            ),
            (LeaseDecision::Updated, LeaseEffect::ReportPairingLock)
        );
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner,
                    outcome: PairSetupOutcome::M5Finished { newly_paired: true },
                },
                t0 + Duration::from_secs(2),
            ),
            (LeaseDecision::Updated, LeaseEffect::CloseWindowAndPublish)
        );
        assert!(!m.is_cooling_down(peer, t0 + Duration::from_secs(2)));

        // Extended grant receiving M1Challenged clamps back down to Provisional.
        let t3 = t0 + Duration::from_secs(3);
        assert_eq!(
            acquire(&mut m, owner, peer, PairSetupRequestKind::M1, t3),
            LeaseDecision::Granted
        );
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner,
                    outcome: PairSetupOutcome::M3Verified,
                },
                t3,
            ),
            (LeaseDecision::Updated, LeaseEffect::ReportPairingLock)
        );
        assert_eq!(
            m.step(
                LeaseEvent::StepCompleted {
                    owner,
                    outcome: PairSetupOutcome::M1Challenged,
                },
                t3,
            ),
            (LeaseDecision::Updated, LeaseEffect::None)
        );
        assert_eq!(
            m.step(LeaseEvent::ConnectionDropped { owner }, t3),
            (LeaseDecision::Updated, LeaseEffect::None)
        );
        assert!(m.is_cooling_down(peer, t3));
    }

    #[test]
    fn cooldown_escalates_prunes_after_quiet_period_and_caps_entries() {
        let mut m = PairLeaseMachine::new(policy());
        let t0 = Instant::now();
        let peer = ip(1);

        // Strike 1: 5s.
        let o1 = Uuid::now_v7();
        assert_eq!(
            acquire(&mut m, o1, peer, PairSetupRequestKind::M1, t0),
            LeaseDecision::Granted
        );
        m.step(LeaseEvent::ConnectionDropped { owner: o1 }, t0);
        let t1 = t0 + DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN;
        assert!(m.is_cooling_down(peer, t1 - Duration::from_millis(1)));
        assert!(!m.is_cooling_down(peer, t1));

        // Strike 2: 10s.
        let o2 = Uuid::now_v7();
        assert_eq!(
            acquire(&mut m, o2, peer, PairSetupRequestKind::M1, t1),
            LeaseDecision::Granted
        );
        m.step(LeaseEvent::ConnectionDropped { owner: o2 }, t1);
        let t2 = t1 + DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN * 2;
        assert!(m.is_cooling_down(peer, t2 - Duration::from_millis(1)));
        assert!(!m.is_cooling_down(peer, t2));

        // After staying expired for MAX_PAIR_SETUP_M1_PEER_COOLDOWN, strike count resets to 1.
        let t3 = t2 + MAX_PAIR_SETUP_M1_PEER_COOLDOWN;
        let o3 = Uuid::now_v7();
        assert_eq!(
            acquire(&mut m, o3, peer, PairSetupRequestKind::M1, t3),
            LeaseDecision::Granted
        );
        m.step(LeaseEvent::ConnectionDropped { owner: o3 }, t3);
        assert!(!m.is_cooling_down(peer, t3 + DEFAULT_PAIR_SETUP_M1_PEER_COOLDOWN));

        // Evicts the earliest-expiring entry once `max_peer_entries` (4) is exceeded.
        for i in 10..15u8 {
            let ti = t3 + Duration::from_millis(u64::from(i));
            let oi = Uuid::now_v7();
            assert_eq!(
                acquire(&mut m, oi, ip(i), PairSetupRequestKind::M1, ti),
                LeaseDecision::Granted
            );
            m.step(LeaseEvent::ConnectionDropped { owner: oi }, ti);
        }
        assert_eq!(m.cooldowns.len(), 4);
        assert!(!m.cooldowns.contains_key(&peer));
    }
}
