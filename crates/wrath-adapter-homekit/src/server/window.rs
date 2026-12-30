//! Explicit, fail-closed pairing window gating `POST /pair-setup`.

use super::*;

#[derive(Debug)]
struct PairingWindowState {
    open: bool,
    expires_at: Option<Instant>,
    generation: u64,
}

/// Shared, fail-closed gate controlling whether the HAP server accepts `POST /pair-setup`.
///
/// Closed by default. Opening or closing increments the generation counter so any handshake
/// that began in an earlier window cannot continue after a close or reopen.
#[derive(Clone, Debug)]
pub struct PairingWindow {
    inner: Arc<Mutex<PairingWindowState>>,
}

impl Default for PairingWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingWindow {
    /// Creates a closed pairing window.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(PairingWindowState {
                open: false,
                expires_at: None,
                generation: 0,
            })),
        }
    }

    /// Opens (or reopens) the pairing window for `ttl`, returning its new generation.
    pub fn open(&self, ttl: Duration) -> u64 {
        let mut guard = self.inner.lock();
        guard.generation = guard.generation.wrapping_add(1);
        guard.open = true;
        guard.expires_at = Instant::now().checked_add(ttl);
        guard.generation
    }

    /// Closes the pairing window immediately and advances its generation.
    pub fn close(&self) {
        let mut guard = self.inner.lock();
        guard.open = false;
        guard.expires_at = None;
        guard.generation = guard.generation.wrapping_add(1);
    }

    /// Returns `true` while the window is open and has not expired.
    pub fn is_open(&self) -> bool {
        self.current_gen().is_some()
    }

    /// Returns the active generation while open and unexpired, or `None` once closed or expired.
    pub fn current_gen(&self) -> Option<u64> {
        let mut guard = self.inner.lock();
        if !guard.open {
            return None;
        }
        if guard.expires_at.is_some_and(|e| Instant::now() >= e) {
            guard.open = false;
            guard.expires_at = None;
            return None;
        }
        Some(guard.generation)
    }
}

impl BridgeState {
    #[allow(dead_code)]
    pub(crate) fn open_pairing_window(&self, ttl: Duration) -> u64 {
        self.pairing_window.open(ttl)
    }

    pub(crate) fn close_pairing_window(&self) {
        self.pairing_window.close();
    }

    #[allow(dead_code)]
    pub(crate) fn is_pairing_window_open(&self) -> bool {
        self.pairing_window.is_open()
    }

    pub(crate) fn pairing_window_gen(&self) -> Option<u64> {
        self.pairing_window.current_gen()
    }
}

impl PairSetupRequestKind {
    fn response_state(self) -> u8 {
        match self {
            Self::M1 | Self::Other => 0x02,
            Self::M3 => 0x04,
            Self::M5 => 0x06,
        }
    }
}

impl PairSetupLease {
    /// Releases the lease without arming the unprogressed-M1 cooldown when the window closed
    /// or reopened mid-handshake (an admin-initiated change, not a stalling peer).
    fn release_for_closed_window(&mut self) {
        let _ = self
            .state
            .step_pair_setup_lease(LeaseEvent::WindowClosed { owner: self.owner });
    }
}

fn tlv_error(state: u8, code: TlvErrorCode) -> HapHttpResponse {
    let mut tlv = TlvList::new();
    tlv.push_u8(TlvTag::STATE, state)
        .push_u8(TlvTag::ERROR, code as u8);
    HapHttpResponse::ok_tlv8(tlv.encode())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowRejection {
    ClosedOrExpired,
    Reopened,
    NoActiveHandshake,
}

fn check_pairing_window(
    kind: PairSetupRequestKind,
    active_gen: Option<u64>,
    handshake_gen: Option<u64>,
) -> Result<u64, WindowRejection> {
    match (kind, active_gen, handshake_gen) {
        (PairSetupRequestKind::M1 | PairSetupRequestKind::Other, Some(g), _) => Ok(g),
        (PairSetupRequestKind::M3 | PairSetupRequestKind::M5, Some(g), Some(h)) if h == g => Ok(g),
        (PairSetupRequestKind::M3 | PairSetupRequestKind::M5, Some(_), Some(_)) => {
            Err(WindowRejection::Reopened)
        }
        (PairSetupRequestKind::M3 | PairSetupRequestKind::M5, Some(_), None) => {
            Err(WindowRejection::NoActiveHandshake)
        }
        (
            PairSetupRequestKind::M1
            | PairSetupRequestKind::M3
            | PairSetupRequestKind::M5
            | PairSetupRequestKind::Other,
            None,
            _,
        ) => Err(WindowRejection::ClosedOrExpired),
    }
}

pub(super) async fn handle_pair_setup(
    body: &[u8],
    state: &BridgeState,
    pair_setup: &mut PairSetupState,
    pair_setup_lease: &mut PairSetupLease,
) -> HapHttpResponse {
    let kind = PairSetupRequestKind::from_body(body);
    let current_gen = match check_pairing_window(
        kind,
        state.pairing_window_gen(),
        pair_setup.window_gen(),
    ) {
        Ok(g) => g,
        Err(reason) => {
            *pair_setup = PairSetupState::new();
            match reason {
                WindowRejection::ClosedOrExpired => {
                    tracing::warn!(
                        "Apple Home pairing was turned away because the pairing window is closed or expired; open it again in Settings or with wrath integrations apple-home --open"
                    );
                    pair_setup_lease.release_for_closed_window();
                }
                WindowRejection::Reopened => {
                    tracing::warn!(
                        "Apple Home pairing was turned away because the pairing window was reopened mid-pairing; try pairing again in the Home app"
                    );
                    pair_setup_lease.release_for_closed_window();
                }
                WindowRejection::NoActiveHandshake => {
                    tracing::warn!(
                        "Apple Home pairing was turned away because no pairing attempt was in progress on this connection; try pairing again in the Home app"
                    );
                    pair_setup_lease.release();
                }
            }
            return tlv_error(kind.response_state(), TlvErrorCode::Unavailable);
        }
    };
    if !pair_setup_lease.try_acquire(kind) {
        // If our own lease expired mid-handshake, reset local PairSetupState cleanly.
        *pair_setup = PairSetupState::new();
        return tlv_error(0x02, TlvErrorCode::Busy);
    }
    let reply = pair_setup
        .handle(body, current_gen, state.store.as_ref(), &state.setup_attempts)
        .await;
    let (_decision, effect) = pair_setup_lease.complete(reply.outcome);
    match effect {
        LeaseEffect::None => {}
        LeaseEffect::ReportPairingLock => {
            state.report_pairing_lock();
        }
        LeaseEffect::CloseWindowAndPublish => {
            state.close_pairing_window();
            // M6 is the exact moment the FIRST controller finishes Pair-Setup, so `sf`
            // must flip 1 -> 0 here (HAP R2 Section 6.4.1 / Table 6-7). The publish is
            // deduplicated, so this is a no-op on the LAN if nothing changed.
            let _ = state.submit(Command::Publish).await;
        }
    }
    HapHttpResponse::ok_tlv8(reply.tlv_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_pairing_window_distinguishes_closed_reopened_and_missing_handshake() {
        for kind in [
            PairSetupRequestKind::M1,
            PairSetupRequestKind::M3,
            PairSetupRequestKind::M5,
            PairSetupRequestKind::Other,
        ] {
            for handshake_gen in [None, Some(1)] {
                assert_eq!(
                    check_pairing_window(kind, None, handshake_gen),
                    Err(WindowRejection::ClosedOrExpired)
                );
            }
        }

        for kind in [PairSetupRequestKind::M1, PairSetupRequestKind::Other] {
            for handshake_gen in [None, Some(1), Some(2)] {
                assert_eq!(check_pairing_window(kind, Some(2), handshake_gen), Ok(2));
            }
        }

        for kind in [PairSetupRequestKind::M3, PairSetupRequestKind::M5] {
            assert_eq!(check_pairing_window(kind, Some(2), Some(2)), Ok(2));
            assert_eq!(
                check_pairing_window(kind, Some(2), Some(1)),
                Err(WindowRejection::Reopened)
            );
            assert_eq!(
                check_pairing_window(kind, Some(2), Some(3)),
                Err(WindowRejection::Reopened)
            );
            assert_eq!(
                check_pairing_window(kind, Some(2), None),
                Err(WindowRejection::NoActiveHandshake)
            );
        }
    }

    #[tokio::test]
    async fn idle_and_auth_failed_handshakes_are_not_classified_as_reopened() {
        let window = PairingWindow::new();
        let active_gen = window.open(Duration::from_secs(300));
        let store = crate::store::InMemoryPairingStore::new("02:10:00:00:00:99", "314-15-926")
            .expect("valid test store");
        let attempts = crate::pairing::SetupAttempts::default();
        let mut pair_setup = PairSetupState::new();

        // Idle connection sending M3 or M5 while the window is open and unchanged.
        for kind in [PairSetupRequestKind::M3, PairSetupRequestKind::M5] {
            assert_eq!(
                check_pairing_window(kind, window.current_gen(), pair_setup.window_gen()),
                Err(WindowRejection::NoActiveHandshake)
            );
        }

        // Start M1, then fail M3 authentication so PairSetupState resets to Idle without
        // the pairing window ever closing or reopening.
        let m1 = TlvList::new()
            .push_u8(TlvTag::STATE, 0x01)
            .push_u8(TlvTag::METHOD, crate::tlv8::PairingMethod::PairSetup as u8)
            .encode();
        let m2_reply = pair_setup.handle(&m1, active_gen, &store, &attempts).await;
        assert_eq!(m2_reply.outcome, PairSetupOutcome::M1Challenged);
        assert_eq!(
            check_pairing_window(
                PairSetupRequestKind::M3,
                window.current_gen(),
                pair_setup.window_gen(),
            ),
            Ok(active_gen)
        );

        let m2 = TlvList::decode(&m2_reply.tlv_bytes).expect("decode M2");
        let srp = crate::crypto::SrpClient::respond(
            "999-99-999",
            m2.require(TlvTag::SALT).expect("M2 salt"),
            m2.require(TlvTag::PUBLIC_KEY).expect("M2 public key"),
        )
        .expect("srp respond");
        let wrong_m3 = TlvList::new()
            .push_u8(TlvTag::STATE, 0x03)
            .push(TlvTag::PUBLIC_KEY, srp.public_key_bytes())
            .push(TlvTag::PROOF, srp.client_proof().to_vec())
            .encode();
        let m4_reply = pair_setup
            .handle(&wrong_m3, active_gen, &store, &attempts)
            .await;
        assert_eq!(m4_reply.outcome, PairSetupOutcome::M3WrongProof);
        assert_eq!(pair_setup.window_gen(), None);
        assert_eq!(window.current_gen(), Some(active_gen));

        for kind in [PairSetupRequestKind::M3, PairSetupRequestKind::M5] {
            assert_eq!(
                check_pairing_window(kind, window.current_gen(), pair_setup.window_gen()),
                Err(WindowRejection::NoActiveHandshake)
            );
        }

        // By contrast, reopening the window while a handshake is active reports Reopened.
        let m2_reply = pair_setup.handle(&m1, active_gen, &store, &attempts).await;
        assert_eq!(m2_reply.outcome, PairSetupOutcome::M1Challenged);
        let reopened_gen = window.open(Duration::from_secs(300));
        assert_ne!(reopened_gen, active_gen);
        for kind in [PairSetupRequestKind::M3, PairSetupRequestKind::M5] {
            assert_eq!(
                check_pairing_window(kind, window.current_gen(), pair_setup.window_gen()),
                Err(WindowRejection::Reopened)
            );
        }
    }
}
