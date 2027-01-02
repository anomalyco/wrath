//! PLM session lifecycle: reconnect loop, keepalive probing, backoff, and close barrier.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use wrath_adapter_sdk::schemas;
use wrath_adapter_sdk::{AdapterRuntime, ByteTransport, SdkError, SdkResult};

use crate::adapter::{
    handle_unsolicited_extended, handle_unsolicited_standard, AdapterState, Discovery, DiscoveryRun,
};
use crate::catalog::Identities;
use crate::device::{DiscoverySummary, ModemInfo};
use crate::plm::{InsteonPlmSession, PlmSessionConfig, UnsolicitedInsteonMessage};

/// Upper bound on each wait slice for a stopped serial I/O task to release its file descriptor
/// before retrying or reopening the port.
pub(crate) const SESSION_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Minimum reconnect / retry delay so `Duration::ZERO` cannot busy-spin.
pub(crate) const MIN_DELAY: Duration = Duration::from_millis(1);

/// Minimum keepalive probe interval so `Duration::ZERO` cannot flood the PLM.
pub(crate) const MIN_KEEPALIVE_INTERVAL: Duration = Duration::from_millis(10);

/// Ceiling applied to all configured lifecycle durations so `Instant` arithmetic never overflows.
pub(crate) const MAX_DURATION: Duration = Duration::from_secs(86_400);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReconnectPolicy {
    pub(crate) keepalive_interval: Option<Duration>,
    pub(crate) keepalive_failures: u8,
    pub(crate) min_delay: Duration,
    pub(crate) max_delay: Duration,
}

impl ReconnectPolicy {
    pub(crate) fn new(
        keepalive_interval: Option<Duration>,
        keepalive_failures: u8,
        reconnect_min_delay: Duration,
        reconnect_max_delay: Duration,
    ) -> Self {
        let min_delay = clamp_duration(reconnect_min_delay, MIN_DELAY);
        let max_delay = clamp_duration(reconnect_max_delay, min_delay);
        Self {
            keepalive_interval: keepalive_interval
                .map(|d| clamp_duration(d, MIN_KEEPALIVE_INTERVAL)),
            keepalive_failures: keepalive_failures.max(1),
            min_delay,
            max_delay,
        }
    }
}

#[derive(Clone)]
pub(crate) struct PlmLoopConfig {
    pub(crate) session: PlmSessionConfig,
    pub(crate) policy: ReconnectPolicy,
    pub(crate) owned_prefix: String,
    pub(crate) discovery: Discovery,
}

/// Active session or the close barrier of the previous session while its serial I/O task is still
/// releasing the exclusive OS file descriptor.
#[derive(Default)]
pub(crate) enum SessionSlot {
    #[default]
    Idle,
    Starting {
        id: u64,
        closed: watch::Receiver<bool>,
    },
    Active {
        id: u64,
        session: InsteonPlmSession,
    },
    Closing {
        id: u64,
        closed: watch::Receiver<bool>,
    },
}

impl SessionSlot {
    pub(crate) fn id(&self) -> Option<u64> {
        match self {
            Self::Idle => None,
            Self::Starting { id, .. } | Self::Active { id, .. } | Self::Closing { id, .. } => {
                Some(*id)
            }
        }
    }
}

/// [`ByteTransport`] wrapper that lets [`crate::InsteonAdapter`] hold either an in-memory test
/// channel or a real serial port behind one `dyn` slot, so all constructors share one runtime path.
pub(crate) struct BoxedTransport(Box<dyn ByteTransport>);

impl BoxedTransport {
    pub(crate) fn new<T: ByteTransport>(transport: T) -> Self {
        Self(Box::new(transport))
    }
}

#[async_trait::async_trait]
impl ByteTransport for BoxedTransport {
    async fn read(&self, buf: &mut [u8]) -> SdkResult<usize> {
        self.0.read(buf).await
    }

    async fn write_all(&self, data: &[u8]) -> SdkResult<()> {
        self.0.write_all(data).await
    }

    async fn flush(&self) -> SdkResult<()> {
        self.0.flush().await
    }
}

/// Opens a fresh transport on adapter start, restart, or reconnect after a disconnect.
pub(crate) type TransportOpener = Arc<dyn Fn() -> SdkResult<BoxedTransport> + Send + Sync>;

type ProbeFuture = Pin<Box<dyn Future<Output = SdkResult<ModemInfo>> + Send>>;

enum SessionEnd {
    Shutdown,
    Disconnected {
        error: SdkError,
        was_connected: bool,
    },
}

/// Ensures the session's serial I/O task is signaled to stop and its close barrier is published
/// even if the `on_run` task is aborted before `stop_session` runs.
struct SessionShutdownGuard {
    id: u64,
    state: Arc<AdapterState>,
    shutdown_tx: watch::Sender<bool>,
    closed_rx: Option<watch::Receiver<bool>>,
}

impl SessionShutdownGuard {
    fn new(
        id: u64,
        state: Arc<AdapterState>,
        shutdown_tx: watch::Sender<bool>,
        closed_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            id,
            state,
            shutdown_tx,
            closed_rx: Some(closed_rx),
        }
    }

    fn begin_close(&mut self) -> Option<watch::Receiver<bool>> {
        let _ = self.shutdown_tx.send_replace(true);
        let closed_rx = self.closed_rx.take()?;
        let mut slot = self.state.session.lock();
        if slot.id() == Some(self.id) {
            *slot = if is_closed(&closed_rx) {
                SessionSlot::Idle
            } else {
                SessionSlot::Closing {
                    id: self.id,
                    closed: closed_rx.clone(),
                }
            };
        }
        Some(closed_rx)
    }
}

impl Drop for SessionShutdownGuard {
    fn drop(&mut self) {
        let _ = self.begin_close();
    }
}

pub(crate) fn is_transport_error(err: &SdkError) -> bool {
    matches!(err, SdkError::Disconnected(_) | SdkError::Io(_))
}

fn clamp_duration(d: Duration, min: Duration) -> Duration {
    d.clamp(min, MAX_DURATION)
}

fn deadline_after(d: Duration) -> tokio::time::Instant {
    let clamped = d.min(MAX_DURATION);
    let now = tokio::time::Instant::now();
    now.checked_add(clamped).unwrap_or(now)
}

fn next_backoff(current: Duration, max: Duration) -> Duration {
    let cap = clamp_duration(max, MIN_DELAY);
    current.saturating_mul(2).clamp(MIN_DELAY, cap)
}

fn is_closed(rx: &watch::Receiver<bool>) -> bool {
    *rx.borrow() || rx.has_changed().is_err()
}

async fn wait_flag(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

fn pending_close(state: &AdapterState) -> Option<(u64, watch::Receiver<bool>)> {
    let mut slot = state.session.lock();
    let (id, rx) = match &*slot {
        SessionSlot::Idle => return None,
        SessionSlot::Starting { id, closed } | SessionSlot::Closing { id, closed } => {
            (*id, closed.clone())
        }
        SessionSlot::Active { id, session } => (*id, session.closed_rx()),
    };
    if is_closed(&rx) {
        *slot = SessionSlot::Idle;
        None
    } else {
        Some((id, rx))
    }
}

fn clear_if_closed(state: &AdapterState, expected_id: u64) {
    let mut slot = state.session.lock();
    if slot.id() != Some(expected_id) {
        return;
    }
    let closed = match &*slot {
        SessionSlot::Idle => false,
        SessionSlot::Starting { closed, .. } | SessionSlot::Closing { closed, .. } => {
            is_closed(closed)
        }
        SessionSlot::Active { session, .. } => is_closed(&session.closed_rx()),
    };
    if closed {
        *slot = SessionSlot::Idle;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseWait {
    Closed,
    StillClosing,
    Shutdown,
}

async fn wait_previous_close_once(
    state: &AdapterState,
    shutdown: &mut watch::Receiver<bool>,
    timeout: Duration,
) -> CloseWait {
    let Some((waited_id, mut closed_rx)) = pending_close(state) else {
        return CloseWait::Closed;
    };
    tokio::select! {
        biased;
        () = wait_flag(shutdown) => CloseWait::Shutdown,
        res = tokio::time::timeout_at(deadline_after(timeout), wait_flag(&mut closed_rx)) => {
            match res {
                Ok(()) => {
                    clear_if_closed(state, waited_id);
                    CloseWait::Closed
                }
                Err(_) => CloseWait::StillClosing,
            }
        }
    }
}

/// Waits until any previous session has dropped its serial port before opening a new one,
/// aborting immediately if `shutdown` fires.
pub(crate) async fn wait_previous_session_closed(
    state: &AdapterState,
    shutdown: &mut watch::Receiver<bool>,
) -> SdkResult<()> {
    loop {
        match wait_previous_close_once(state, shutdown, SESSION_CLOSE_TIMEOUT).await {
            CloseWait::Closed => return Ok(()),
            CloseWait::StillClosing => {
                tracing::debug!("Insteon PLM serial port is still closing; waiting before reopen");
            }
            CloseWait::Shutdown => {
                return Err(SdkError::Disconnected(
                    "Insteon PLM stopped while waiting for the previous serial port to close"
                        .to_string(),
                ));
            }
        }
    }
}

pub(crate) async fn sleep_or_shutdown(
    delay: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        biased;
        () = wait_flag(shutdown) => false,
        () = tokio::time::sleep_until(deadline_after(delay)) => true,
    }
}

async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn await_probe(probe: &mut Option<ProbeFuture>) -> SdkResult<ModemInfo> {
    match probe.as_mut() {
        Some(fut) => fut.await,
        None => std::future::pending().await,
    }
}

/// Clears the active session, signals its I/O tasks to stop, and waits briefly for the serial
/// task to exit and drop its transport. If it does not finish in time, the close barrier stays in
/// `state.session` so no caller reopens the port while the old file descriptor may still be held.
async fn stop_session(
    state: &AdapterState,
    mut guard: SessionShutdownGuard,
    session: InsteonPlmSession,
) {
    let session_id = guard.id;
    let closed_rx = guard.begin_close();
    drop(session);
    if let Some(mut closed_rx) = closed_rx {
        if !is_closed(&closed_rx) {
            match tokio::time::timeout_at(
                deadline_after(SESSION_CLOSE_TIMEOUT),
                wait_flag(&mut closed_rx),
            )
            .await
            {
                Ok(()) => clear_if_closed(state, session_id),
                Err(_) => {
                    tracing::warn!(
                        "Insteon PLM serial port did not close in time; waiting before reopening"
                    );
                }
            }
        }
    }
}

fn mark_all_devices_down(state: &AdapterState) {
    let things: Vec<_> = state
        .devices
        .read()
        .by_address
        .values()
        .map(|device| device.thing.clone())
        .collect();
    for thing in things {
        if let Err(error) = thing.emit(
            schemas::availability(),
            serde_json::json!({"status": "down"}),
        ) {
            tracing::debug!(%error, "could not report unavailable Insteon device");
        }
    }
}

/// Retries background discovery reconciliation (cached ALDB walk + initial status poll) with
/// bounded backoff on non-transport errors so a transient ALDB timeout never leaves cached devices
/// stuck unavailable. Transport errors propagate immediately to trigger a reconnect.
async fn finish_with_retry(
    run: &DiscoveryRun<'_>,
    summary: DiscoverySummary,
    cached: Option<Identities>,
    policy: ReconnectPolicy,
) -> SdkResult<()> {
    let mut backoff = policy.min_delay;
    loop {
        match run.finish(summary.clone(), cached.clone()).await {
            Ok(()) => return Ok(()),
            Err(error) if is_transport_error(&error) => return Err(error),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "Insteon discovery failed, keeping known devices and retrying"
                );
                tokio::time::sleep_until(deadline_after(backoff)).await;
                backoff = next_backoff(backoff, policy.max_delay);
            }
        }
    }
}

pub(crate) async fn run_plm_loop(
    rt: AdapterRuntime,
    initial_transport: BoxedTransport,
    opener: Option<TransportOpener>,
    cfg: PlmLoopConfig,
    state: Arc<AdapterState>,
    discovery_tx: watch::Sender<Option<Result<DiscoverySummary, String>>>,
) -> SdkResult<()> {
    let mut shutdown = rt.shutdown();
    let mut next_transport = Some(initial_transport);
    let mut backoff = cfg.policy.min_delay;
    let mut is_down = false;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        let transport = match next_transport.take() {
            Some(transport) => transport,
            None => {
                let Some(ref open) = opener else {
                    return Err(SdkError::Disconnected(
                        "Insteon serial transport already consumed".to_string(),
                    ));
                };
                match wait_previous_close_once(&state, &mut shutdown, SESSION_CLOSE_TIMEOUT).await {
                    CloseWait::Closed => {}
                    CloseWait::Shutdown => return Ok(()),
                    CloseWait::StillClosing => {
                        tracing::debug!(
                            "Insteon PLM serial port is still closing; delaying reopen"
                        );
                        if !sleep_or_shutdown(backoff, &mut shutdown).await {
                            return Ok(());
                        }
                        backoff = next_backoff(backoff, cfg.policy.max_delay);
                        continue;
                    }
                }
                match open() {
                    Ok(transport) => transport,
                    Err(error) => {
                        tracing::debug!(%error, "Insteon PLM serial port still unavailable");
                        rt.not_connected(&error);
                        if !sleep_or_shutdown(backoff, &mut shutdown).await {
                            return Ok(());
                        }
                        backoff = next_backoff(backoff, cfg.policy.max_delay);
                        continue;
                    }
                }
            }
        };

        let end = run_plm_session(
            &rt,
            transport,
            &cfg,
            &state,
            &discovery_tx,
            &mut shutdown,
        )
        .await;

        match end {
            SessionEnd::Shutdown => return Ok(()),
            SessionEnd::Disconnected {
                error,
                was_connected,
            } => {
                if was_connected {
                    backoff = cfg.policy.min_delay;
                    is_down = false;
                }
                if !is_down {
                    is_down = true;
                    mark_all_devices_down(&state);
                    if opener.is_some() {
                        tracing::warn!(%error, "Insteon PLM disconnected; will reconnect");
                    } else {
                        tracing::warn!(%error, "Insteon PLM disconnected");
                    }
                } else {
                    tracing::debug!(%error, "Insteon PLM reconnect attempt failed");
                }
                rt.not_connected(&error);

                if opener.is_none() {
                    return Err(error);
                }
                if !sleep_or_shutdown(backoff, &mut shutdown).await {
                    return Ok(());
                }
                backoff = next_backoff(backoff, cfg.policy.max_delay);
            }
        }
    }
}

async fn run_plm_session(
    rt: &AdapterRuntime,
    transport: BoxedTransport,
    cfg: &PlmLoopConfig,
    state: &Arc<AdapterState>,
    discovery_tx: &watch::Sender<Option<Result<DiscoverySummary, String>>>,
    shutdown: &mut watch::Receiver<bool>,
) -> SessionEnd {
    let session_id = state
        .next_session_id
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let (session_shutdown_tx, session_shutdown_rx) = watch::channel(false);
    let (session, mut unsolicited_rx) = InsteonPlmSession::spawn_router(
        transport,
        cfg.session.clone(),
        session_shutdown_rx,
        Arc::clone(&state.positions),
    );
    let closed_rx = session.closed_rx();
    // Publish the Starting barrier before awaiting `run.start()` so a fast restart waits on this
    // session's serial port instead of seeing `Idle` and racing the exclusive fd.
    *state.session.lock() = SessionSlot::Starting {
        id: session_id,
        closed: closed_rx.clone(),
    };
    let guard = SessionShutdownGuard::new(
        session_id,
        Arc::clone(state),
        session_shutdown_tx,
        closed_rx,
    );
    let _ = discovery_tx.send_replace(None);
    // A new session reads every device again; publish each state even when it did not change.
    state.words.forget_published();

    let end = {
        let run = DiscoveryRun {
            rt,
            session_id,
            session: &session,
            config: &cfg.discovery,
            state,
            prefix: &cfg.owned_prefix,
        };
        let started = tokio::select! {
            biased;
            () = wait_flag(shutdown) => None,
            res = run.start() => Some(res),
        };
        match started {
            None => SessionEnd::Shutdown,
            Some(Err(error)) if *shutdown.borrow() => {
                let _ = error;
                SessionEnd::Shutdown
            }
            Some(Err(error)) => {
                let _ = discovery_tx.send(Some(Err(error.to_string())));
                SessionEnd::Disconnected {
                    error,
                    was_connected: false,
                }
            }
            Some(Ok((summary, cached))) => {
                rt.connected();
                tracing::info!(
                    modem = %summary.modem.address,
                    devices = summary.devices.len(),
                    cached = cached.is_some(),
                    "Insteon 2413S PLM ready"
                );
                let _ = discovery_tx.send(Some(Ok(summary.clone())));

                // Keep one pinned future across unsolicited messages. Dropping this block
                // cancels discovery, its retry wait, status polling, and any active probe together.
                let background = finish_with_retry(&run, summary, cached, cfg.policy);
                tokio::pin!(background);
                let mut finished = false;
                let mut probe: Option<ProbeFuture> = None;
                let mut consecutive_failures: u8 = 0;
                // Only confirmed inbound frames from the PLM (never outbound command attempts)
                // reset the keepalive timer, and probing stays armed while `background` runs so
                // a stalled or repeatedly-preempted ALDB walk cannot mask a silent hang.
                let mut last_rx = session.received_frames();
                let next_deadline = || cfg.policy.keepalive_interval.map(deadline_after);
                let mut keepalive_deadline = next_deadline();

                loop {
                    let has_probe = probe.is_some();
                    tokio::select! {
                        biased;
                        () = wait_flag(shutdown) => {
                            break SessionEnd::Shutdown;
                        }
                        result = &mut background, if !finished => {
                            finished = true;
                            if let Err(error) = result {
                                break if *shutdown.borrow() {
                                    SessionEnd::Shutdown
                                } else {
                                    SessionEnd::Disconnected { error, was_connected: true }
                                };
                            }
                            let cur_rx = session.received_frames();
                            if cur_rx != last_rx {
                                consecutive_failures = 0;
                                last_rx = cur_rx;
                                keepalive_deadline = next_deadline();
                            }
                        }
                        maybe_msg = unsolicited_rx.recv() => {
                            let Some(msg) = maybe_msg else {
                                break if *shutdown.borrow() {
                                    SessionEnd::Shutdown
                                } else {
                                    SessionEnd::Disconnected {
                                        error: SdkError::Disconnected(
                                            "Insteon PLM serial connection closed".to_string(),
                                        ),
                                        was_connected: true,
                                    }
                                };
                            };
                            let position = msg.position;
                            match msg.message {
                                UnsolicitedInsteonMessage::Standard(std_msg) => {
                                    handle_unsolicited_standard(state, std_msg, position);
                                }
                                UnsolicitedInsteonMessage::Extended(ext_msg) => {
                                    handle_unsolicited_extended(state, ext_msg, position);
                                }
                            }
                            consecutive_failures = 0;
                            last_rx = session.received_frames();
                            keepalive_deadline = next_deadline();
                        }
                        res = await_probe(&mut probe), if has_probe => {
                            probe = None;
                            match res {
                                Ok(_) => {
                                    consecutive_failures = 0;
                                    last_rx = session.received_frames();
                                    keepalive_deadline = next_deadline();
                                }
                                Err(error) => {
                                    if *shutdown.borrow() {
                                        break SessionEnd::Shutdown;
                                    }
                                    if is_transport_error(&error) {
                                        break SessionEnd::Disconnected {
                                            error,
                                            was_connected: true,
                                        };
                                    }
                                    let rx_now = session.received_frames();
                                    if rx_now != last_rx {
                                        // A confirmed inbound frame (e.g. a direct command reply
                                        // delivered to a waiter) arrived while the probe waited.
                                        consecutive_failures = 0;
                                        last_rx = rx_now;
                                        keepalive_deadline = next_deadline();
                                        continue;
                                    }
                                    consecutive_failures = consecutive_failures.saturating_add(1);
                                    if consecutive_failures >= cfg.policy.keepalive_failures {
                                        break SessionEnd::Disconnected {
                                            error: SdkError::Disconnected(format!(
                                                "Insteon PLM stopped answering after {consecutive_failures} checks: {error}"
                                            )),
                                            was_connected: true,
                                        };
                                    }
                                    tracing::debug!(
                                        %error,
                                        attempt = consecutive_failures,
                                        limit = cfg.policy.keepalive_failures,
                                        "Insteon PLM keepalive check failed"
                                    );
                                    keepalive_deadline = next_deadline();
                                }
                            }
                        }
                        () = sleep_until_opt(keepalive_deadline), if !has_probe && keepalive_deadline.is_some() => {
                            let cur_rx = session.received_frames();
                            if cur_rx != last_rx {
                                consecutive_failures = 0;
                                last_rx = cur_rx;
                                keepalive_deadline = next_deadline();
                            } else {
                                let probe_session = session.clone();
                                probe = Some(Box::pin(async move {
                                    probe_session.get_im_info().await
                                }));
                            }
                        }
                    }
                }
            }
        }
    };

    stop_session(state, guard, session).await;
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_policy_normalizes_zero_and_extreme_durations() {
        let zero = ReconnectPolicy::new(Some(Duration::ZERO), 0, Duration::ZERO, Duration::ZERO);
        assert_eq!(zero.keepalive_interval, Some(MIN_KEEPALIVE_INTERVAL));
        assert_eq!(zero.keepalive_failures, 1);
        assert_eq!(zero.min_delay, MIN_DELAY);
        assert_eq!(zero.max_delay, MIN_DELAY);

        let max = ReconnectPolicy::new(Some(Duration::MAX), 3, Duration::MAX, Duration::MAX);
        assert_eq!(max.keepalive_interval, Some(MAX_DURATION));
        assert_eq!(max.keepalive_failures, 3);
        assert_eq!(max.min_delay, MAX_DURATION);
        assert_eq!(max.max_delay, MAX_DURATION);

        let inverted = ReconnectPolicy::new(
            None,
            2,
            Duration::from_secs(10),
            Duration::from_millis(5),
        );
        assert_eq!(inverted.keepalive_interval, None);
        assert_eq!(inverted.min_delay, Duration::from_secs(10));
        assert_eq!(inverted.max_delay, Duration::from_secs(10));

        assert_eq!(next_backoff(Duration::ZERO, Duration::ZERO), MIN_DELAY);
        assert_eq!(next_backoff(Duration::MAX, Duration::MAX), MAX_DURATION);
        let before = tokio::time::Instant::now();
        let deadline = deadline_after(Duration::MAX);
        assert!(deadline >= before);
    }

    #[tokio::test]
    async fn close_barrier_blocks_until_previous_session_closes_or_shutdown() {
        let state = Arc::new(AdapterState::default());
        let (session_shutdown_tx, session_shutdown_rx) = watch::channel(false);
        let (closed_tx, closed_rx) = watch::channel(false);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        *state.session.lock() = SessionSlot::Starting {
            id: 1,
            closed: closed_rx.clone(),
        };

        // Dropping the guard (simulating an aborted on_run task) signals shutdown and retains
        // the close barrier in `state.session`.
        drop(SessionShutdownGuard::new(
            1,
            Arc::clone(&state),
            session_shutdown_tx,
            closed_rx,
        ));
        assert!(*session_shutdown_rx.borrow());

        assert_eq!(
            wait_previous_close_once(&state, &mut shutdown_rx, Duration::from_millis(10)).await,
            CloseWait::StillClosing
        );
        assert!(matches!(
            *state.session.lock(),
            SessionSlot::Closing { id: 1, .. }
        ));

        // Shutdown aborts the wait immediately without clearing the still-open barrier.
        let _ = shutdown_tx.send_replace(true);
        assert!(wait_previous_session_closed(&state, &mut shutdown_rx)
            .await
            .is_err());
        assert!(matches!(
            *state.session.lock(),
            SessionSlot::Closing { id: 1, .. }
        ));

        // Once the previous transport closes, the barrier clears to Idle.
        let (_shutdown_tx2, mut shutdown_rx2) = watch::channel(false);
        let _ = closed_tx.send_replace(true);
        assert!(wait_previous_session_closed(&state, &mut shutdown_rx2)
            .await
            .is_ok());
        assert!(matches!(*state.session.lock(), SessionSlot::Idle));
    }

    #[tokio::test]
    async fn starting_blocks_wait_and_stale_guard_does_not_clobber_active_session() {
        let state = Arc::new(AdapterState::default());
        let (starting_closed_tx, starting_closed_rx) = watch::channel(false);
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

        *state.session.lock() = SessionSlot::Starting {
            id: 1,
            closed: starting_closed_rx,
        };
        assert_eq!(
            wait_previous_close_once(&state, &mut shutdown_rx, Duration::from_millis(10)).await,
            CloseWait::StillClosing
        );

        let wait_state = Arc::clone(&state);
        let mut wait_shutdown = shutdown_rx.clone();
        let waiter = tokio::spawn(async move {
            wait_previous_session_closed(&wait_state, &mut wait_shutdown).await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!waiter.is_finished());

        let _ = starting_closed_tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("wait_previous_session_closed should wake when Starting closes")
            .unwrap()
            .unwrap();
        assert!(matches!(*state.session.lock(), SessionSlot::Idle));

        // A delayed guard from session 1 must never overwrite or clear a newer Active session 2.
        let (old_shutdown_tx, old_shutdown_rx) = watch::channel(false);
        let (_old_closed_tx, old_closed_rx) = watch::channel(false);
        let old_guard =
            SessionShutdownGuard::new(1, Arc::clone(&state), old_shutdown_tx, old_closed_rx);

        let (port, _peer) = wrath_adapter_sdk::ByteChannel::pair(64);
        let (stop2_tx, stop2_rx) = watch::channel(false);
        let (session2, _events2) = InsteonPlmSession::spawn_router(
            port,
            PlmSessionConfig::default(),
            stop2_rx,
            Arc::clone(&state.positions),
        );
        *state.session.lock() = SessionSlot::Active {
            id: 2,
            session: session2.clone(),
        };

        drop(old_guard);
        assert!(*old_shutdown_rx.borrow());
        assert!(matches!(
            *state.session.lock(),
            SessionSlot::Active { id: 2, .. }
        ));

        // An already-closed stale guard and stale clear_if_closed also leave session 2 intact.
        let (old_shutdown_tx2, _old_shutdown_rx2) = watch::channel(false);
        let (_old_closed_tx2, old_closed_rx2) = watch::channel(true);
        drop(SessionShutdownGuard::new(
            1,
            Arc::clone(&state),
            old_shutdown_tx2,
            old_closed_rx2,
        ));
        clear_if_closed(&state, 1);
        assert!(matches!(
            *state.session.lock(),
            SessionSlot::Active { id: 2, .. }
        ));

        let _ = stop2_tx.send_replace(true);
        session2.closed().await;
    }
}
