//! Bounded, fair, per-session relay-bound outbox split into producer ([`Outbox`]) and consumer
//! ([`OutboxConsumer`]) halves so the writer task never holds the doorbell sender alive.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};

use super::lifecycle::OutboxPhase;
use super::{OUTBOUND_SEND_TIMEOUT, SESSION_OUTBOUND_BUDGET_BYTES, SESSION_OUTBOUND_QUEUE};
use crate::error::RelayError;

/// The outbound budget of one session: how much of the shared [`Outbox`] it may occupy.
pub(super) struct SessionOutbound {
    /// Outbox key: this session instance's generation, unique for the life of the tunnel.
    key: u64,
    /// Per-session frame slots ([`SESSION_OUTBOUND_QUEUE`]).
    frames: Arc<Semaphore>,
    /// Per-session queued-byte budget ([`SESSION_OUTBOUND_BUDGET_BYTES`]).
    budget: Arc<Semaphore>,
}

impl SessionOutbound {
    /// Builds the budget for the session instance identified by `key`.
    pub(super) fn new(key: u64) -> Self {
        Self {
            key,
            frames: Arc::new(Semaphore::new(SESSION_OUTBOUND_QUEUE)),
            budget: Arc::new(Semaphore::new(SESSION_OUTBOUND_BUDGET_BYTES)),
        }
    }

    #[cfg(test)]
    pub(super) fn available_frames(&self) -> usize {
        self.frames.available_permits()
    }
}

/// One queued relay-bound frame plus the permits that keep it accounted for.
pub(super) struct QueuedFrame {
    /// The fully encoded relay message.
    pub(super) bytes: Vec<u8>,
    /// Tunnel-wide slot from the outbox semaphore.
    _slot: OwnedSemaphorePermit,
    /// Per-session frame slot.
    _frames: OwnedSemaphorePermit,
    /// Per-session byte budget.
    _budget: OwnedSemaphorePermit,
}

/// One session's queue of relay-bound frames.
struct SessionQueue {
    /// Frames waiting to be written, oldest first.
    frames: VecDeque<QueuedFrame>,
    /// Set once the session has ended: no further frame is accepted, and the writer drops the
    /// queue as soon as it has written what was already queued.
    retired: bool,
}

/// The per-session queues of relay-bound frames, and the ring the writer drains them from.
struct OutboxState {
    /// Frames waiting to be written, keyed by session generation.
    queues: HashMap<u64, SessionQueue>,
    /// Round-robin ring of the session keys whose queue is currently non-empty.
    order: VecDeque<u64>,
    /// Monotonic lifecycle phase; once `Closed`, no further frame is accepted.
    phase: OutboxPhase,
}

struct OutboxInner {
    // LOCK-JUSTIFICATION: synchronous Drop and session teardown close/retire queues shared with the writer task.
    state: Mutex<OutboxState>,
    /// Tunnel-wide frame slots.
    slots: Arc<Semaphore>,
    /// Wakes producers blocked on per-session permits and the writer blocked in an outbound send.
    closed: Notify,
}

impl OutboxInner {
    fn close(&self) {
        lock_outbox(&self.state).phase = OutboxPhase::Closed;
        self.slots.close();
        self.closed.notify_waiters();
    }

    async fn wait_closed(&self) {
        let notified = self.closed.notified();
        tokio::pin!(notified);
        let _ = notified.as_mut().enable();
        let already_closed = lock_outbox(&self.state).phase == OutboxPhase::Closed;
        if already_closed {
            return;
        }
        notified.await;
    }
}

/// Producer half of the relay-bound outbox: one bounded queue per session.
pub(super) struct Outbox {
    inner: Arc<OutboxInner>,
    /// Doorbell rung whenever a frame is queued or the outbox is closed.
    bell: mpsc::Sender<()>,
}

/// Consumer half owned exclusively by the single writer task.
///
/// Holds no [`mpsc::Sender`], so dropping every [`Outbox`] closes the doorbell cleanly.
pub(super) struct OutboxConsumer {
    inner: Arc<OutboxInner>,
    bell: mpsc::Receiver<()>,
}

impl Outbox {
    /// Builds an outbox holding at most `slots` frames across all sessions, plus its consumer.
    pub(super) fn new(slots: usize) -> (Self, OutboxConsumer) {
        let (bell_tx, bell_rx) = mpsc::channel::<()>(1);
        let inner = Arc::new(OutboxInner {
            state: Mutex::new(OutboxState {
                queues: HashMap::new(),
                order: VecDeque::new(),
                phase: OutboxPhase::Open,
            }),
            slots: Arc::new(Semaphore::new(slots)),
            closed: Notify::new(),
        });
        (
            Self {
                inner: Arc::clone(&inner),
                bell: bell_tx,
            },
            OutboxConsumer {
                inner,
                bell: bell_rx,
            },
        )
    }

    /// Queues one already-encoded relay message for `session`, waiting for room if necessary.
    pub(super) async fn push(
        &self,
        session: &SessionOutbound,
        bytes: Vec<u8>,
    ) -> Result<(), RelayError> {
        if bytes.len() > SESSION_OUTBOUND_BUDGET_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: bytes.len(),
                limit: SESSION_OUTBOUND_BUDGET_BYTES,
            });
        }
        let permits = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let slots = Arc::clone(&self.inner.slots);
        let frames = Arc::clone(&session.frames);
        let budget = Arc::clone(&session.budget);
        let acquire = async {
            tokio::select! {
                biased;
                () = self.inner.wait_closed() => None,
                acquired = async {
                    let slot = slots.acquire_owned().await.ok()?;
                    let frame_permit = frames.acquire_owned().await.ok()?;
                    let budget_permit = budget.acquire_many_owned(permits).await.ok()?;
                    Some((slot, frame_permit, budget_permit))
                } => acquired,
            }
        };
        let acquired = tokio::time::timeout(OUTBOUND_SEND_TIMEOUT, acquire)
            .await
            .map_err(|_| RelayError::Timeout("relay outbound queue stayed full".to_string()))?;
        let Some((slot, frame_permit, budget_permit)) = acquired else {
            return Err(RelayError::RelayClosed(
                "relay outbound queue is unavailable".to_string(),
            ));
        };

        {
            let mut state = lock_outbox(&self.inner.state);
            match state.phase {
                OutboxPhase::Open => {}
                OutboxPhase::Closed => {
                    return Err(RelayError::RelayClosed(
                        "relay outbound queue is closed".to_string(),
                    ));
                }
            }
            let state = &mut *state;
            let queue = state.queues.entry(session.key).or_insert_with(|| SessionQueue {
                frames: VecDeque::new(),
                retired: false,
            });
            if queue.retired {
                return Err(RelayError::RelayClosed(
                    "session outbound queue is retired".to_string(),
                ));
            }
            if queue.frames.is_empty() {
                state.order.push_back(session.key);
            }
            queue.frames.push_back(QueuedFrame {
                bytes,
                _slot: slot,
                _frames: frame_permit,
                _budget: budget_permit,
            });
        }
        let _ = self.bell.try_send(());
        Ok(())
    }

    /// Retires a session's queue: it accepts nothing further and is dropped once drained.
    pub(super) fn retire_session(&self, key: u64) {
        let mut state = lock_outbox(&self.inner.state);
        if let Some(queue) = state.queues.get_mut(&key) {
            queue.retired = true;
        }
    }

    /// Discards a session's queue outright, releasing every permit its frames held.
    pub(super) fn drop_session(&self, key: u64) {
        let mut state = lock_outbox(&self.inner.state);
        state.queues.remove(&key);
        state.order.retain(|candidate| *candidate != key);
    }

    /// Refuses further frames, wakes blocked producers immediately, and wakes the writer.
    pub(super) fn close(&self) {
        self.inner.close();
        let _ = self.bell.try_send(());
    }

    #[cfg(test)]
    pub(super) fn available_slots(&self) -> usize {
        self.inner.slots.available_permits()
    }
}

impl OutboxConsumer {
    /// Atomically pops the next frame (round-robin across live sessions) and reads the phase.
    pub(super) fn pop_and_phase(&self) -> (Option<QueuedFrame>, OutboxPhase) {
        let mut state = lock_outbox(&self.inner.state);
        let phase = state.phase;
        while let Some(key) = state.order.pop_front() {
            let Some(queue) = state.queues.get_mut(&key) else {
                continue;
            };
            let frame = queue.frames.pop_front();
            if queue.frames.is_empty() {
                state.queues.remove(&key);
            } else {
                state.order.push_back(key);
            }
            if frame.is_some() {
                return (frame, phase);
            }
        }
        (None, phase)
    }

    /// Waits for the doorbell. Returns `false` once every [`Outbox`] producer has been dropped.
    pub(super) async fn wait_bell(&mut self) -> bool {
        self.bell.recv().await.is_some()
    }

    /// Resolves once the outbox transitions to [`OutboxPhase::Closed`].
    pub(super) async fn wait_closed(&self) {
        self.inner.wait_closed().await;
    }

    /// Marks the outbox closed and wakes blocked producers without holding a doorbell sender.
    pub(super) fn close(&self) {
        self.inner.close();
    }
}

/// Locks the outbox without ever panicking.
fn lock_outbox(state: &Mutex<OutboxState>) -> MutexGuard<'_, OutboxState> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
