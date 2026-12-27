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
        if self.held {
            let mut guard = self.state.pair_setup_lease.lock();
            if guard.as_ref().is_some_and(|e| e.owner == self.owner) {
                guard.take();
            }
            self.held = false;
        }
    }
}

fn tlv_error(state: u8, code: TlvErrorCode) -> HapHttpResponse {
    let mut tlv = TlvList::new();
    tlv.push_u8(TlvTag::STATE, state)
        .push_u8(TlvTag::ERROR, code as u8);
    HapHttpResponse::ok_tlv8(tlv.encode())
}

pub(super) async fn handle_pair_setup(
    body: &[u8],
    state: &BridgeState,
    pair_setup: &mut PairSetupState,
    pair_setup_lease: &mut PairSetupLease,
) -> HapHttpResponse {
    let kind = PairSetupRequestKind::from_body(body);
    let current_gen = match (kind, state.pairing_window_gen()) {
        (PairSetupRequestKind::M1 | PairSetupRequestKind::Other, Some(g)) => g,
        (PairSetupRequestKind::M3 | PairSetupRequestKind::M5, Some(g))
            if pair_setup.window_gen() == Some(g) =>
        {
            g
        }
        _ => {
            *pair_setup = PairSetupState::new();
            pair_setup_lease.release_for_closed_window();
            return tlv_error(kind.response_state(), TlvErrorCode::Unavailable);
        }
    };
    if kind.starts_handshake() && pair_setup.window_gen().is_some_and(|g| g != current_gen) {
        *pair_setup = PairSetupState::new();
    }
    if !pair_setup_lease.try_acquire(kind) {
        // If our own lease expired mid-handshake, reset local PairSetupState cleanly.
        *pair_setup = PairSetupState::new();
        return tlv_error(0x02, TlvErrorCode::Busy);
    }
    let reply = pair_setup
        .handle(body, state.store.as_ref(), &state.setup_attempts)
        .await;
    if !pair_setup.is_active() {
        pair_setup.set_window_gen(None);
        pair_setup_lease.release();
    } else if kind == PairSetupRequestKind::M1 {
        pair_setup.set_window_gen(Some(current_gen));
    } else if kind == PairSetupRequestKind::M3 {
        // A valid M3 proof: possession of the setup code was just demonstrated, so the
        // lease may now be held for the full TTL and this peer's M1 cooldown is cleared.
        pair_setup_lease.extend();
    }
    if kind == PairSetupRequestKind::M3 {
        state.report_pairing_lock();
    }
    if reply.newly_paired || (kind == PairSetupRequestKind::M5 && state.store.is_paired()) {
        state.close_pairing_window();
    }
    if reply.newly_paired {
        // M6 is the exact moment the FIRST controller finishes Pair-Setup, so `sf`
        // must flip 1 -> 0 here (HAP R2 Section 6.4.1 / Table 6-7). The publish is
        // deduplicated, so this is a no-op on the LAN if nothing changed.
        let _ = state.submit(Command::Publish).await;
    }
    HapHttpResponse::ok_tlv8(reply.tlv_bytes)
}
