//! Pure, sealed lifecycle state machines for [`super::RunningHubTunnel`], its outbox phase, and
//! its writer task.
//!
//! Zero locks, zero I/O, and zero calls to `Instant::now()`: callers inject `now` explicitly and
//! execute the returned effects in the imperative shell.

use std::time::Duration;

use tokio::time::Instant;

// ---------------------------------------------------------------------------------------
// Tunnel handle lifecycle
// ---------------------------------------------------------------------------------------

/// Sealed lifecycle driving `RunningHubTunnel::shutdown`, `wait`, and `Drop`.
pub(super) struct TunnelLifecycle {
    state: TunnelState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunnelState {
    Running,
    /// Shutdown was requested (or the writer exited); awaiting `reader` exit.
    StoppingReader,
    /// `reader` exited; the outbox is closed and `writer` is draining until `deadline`.
    DrainingWriter { deadline: Instant },
    Closed,
}

/// Events observed by the `RunningHubTunnel` shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TunnelEvent {
    ShutdownRequested,
    ReaderExited,
    WriterExited,
    DrainTimeout,
    HandleDropped,
}

/// Effects the `RunningHubTunnel` shell must execute after a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TunnelEffect {
    SignalShutdown,
    AbortAllSessions,
    CloseOutbox,
    AwaitWriterUntil(Instant),
    AbortReader,
    AbortWriter,
}

impl TunnelLifecycle {
    /// Starts a lifecycle in the running phase.
    pub(super) fn new() -> Self {
        Self {
            state: TunnelState::Running,
        }
    }

    /// Advances the lifecycle by one event and returns the effects to execute in order.
    pub(super) fn step(
        &mut self,
        event: TunnelEvent,
        now: Instant,
        drain_timeout: Duration,
    ) -> Vec<TunnelEffect> {
        let (next, effects) = step_tunnel(self.state, event, now, drain_timeout);
        self.state = next;
        effects
    }
}

fn step_tunnel(
    state: TunnelState,
    event: TunnelEvent,
    now: Instant,
    drain_timeout: Duration,
) -> (TunnelState, Vec<TunnelEffect>) {
    match (state, event) {
        (TunnelState::Running, TunnelEvent::ShutdownRequested)
        | (TunnelState::Running, TunnelEvent::WriterExited) => (
            TunnelState::StoppingReader,
            vec![
                TunnelEffect::SignalShutdown,
                TunnelEffect::AbortAllSessions,
                TunnelEffect::CloseOutbox,
            ],
        ),
        (TunnelState::Running, TunnelEvent::ReaderExited)
        | (TunnelState::StoppingReader, TunnelEvent::ReaderExited) => {
            let deadline = now + drain_timeout;
            (
                TunnelState::DrainingWriter { deadline },
                vec![
                    TunnelEffect::AbortAllSessions,
                    TunnelEffect::CloseOutbox,
                    TunnelEffect::AwaitWriterUntil(deadline),
                ],
            )
        }
        (TunnelState::Running, TunnelEvent::DrainTimeout)
        | (TunnelState::StoppingReader, TunnelEvent::ShutdownRequested)
        | (TunnelState::StoppingReader, TunnelEvent::WriterExited)
        | (TunnelState::StoppingReader, TunnelEvent::DrainTimeout) => (state, Vec::new()),

        (TunnelState::DrainingWriter { .. }, TunnelEvent::WriterExited) => {
            (TunnelState::Closed, Vec::new())
        }
        (TunnelState::DrainingWriter { deadline }, TunnelEvent::DrainTimeout) => {
            if now < deadline {
                (
                    TunnelState::DrainingWriter { deadline },
                    vec![TunnelEffect::AwaitWriterUntil(deadline)],
                )
            } else {
                (TunnelState::Closed, vec![TunnelEffect::AbortWriter])
            }
        }
        (TunnelState::DrainingWriter { .. }, TunnelEvent::ShutdownRequested)
        | (TunnelState::DrainingWriter { .. }, TunnelEvent::ReaderExited) => (state, Vec::new()),

        // Synchronous `Drop` cannot `.await`, so abort both tasks after signalling shutdown and
        // closing the outbox to guarantee no leaked writer task or stuck relay socket.
        (TunnelState::Running, TunnelEvent::HandleDropped)
        | (TunnelState::StoppingReader, TunnelEvent::HandleDropped) => (
            TunnelState::Closed,
            vec![
                TunnelEffect::SignalShutdown,
                TunnelEffect::AbortAllSessions,
                TunnelEffect::CloseOutbox,
                TunnelEffect::AbortReader,
                TunnelEffect::AbortWriter,
            ],
        ),
        (TunnelState::DrainingWriter { .. }, TunnelEvent::HandleDropped) => (
            TunnelState::Closed,
            vec![TunnelEffect::CloseOutbox, TunnelEffect::AbortWriter],
        ),

        (TunnelState::Closed, TunnelEvent::ShutdownRequested)
        | (TunnelState::Closed, TunnelEvent::ReaderExited)
        | (TunnelState::Closed, TunnelEvent::WriterExited)
        | (TunnelState::Closed, TunnelEvent::DrainTimeout)
        | (TunnelState::Closed, TunnelEvent::HandleDropped) => (TunnelState::Closed, Vec::new()),
    }
}

// ---------------------------------------------------------------------------------------
// Outbox phase
// ---------------------------------------------------------------------------------------

/// Monotonic phase of the relay-bound outbox (`Open` -> `Closed` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutboxPhase {
    Open,
    Closed,
}

// ---------------------------------------------------------------------------------------
// Writer loop lifecycle
// ---------------------------------------------------------------------------------------

/// Sealed lifecycle driving the hub tunnel's single WebSocket writer task.
pub(super) struct WriterLifecycle {
    state: WriterState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriterState {
    Active { next_keepalive: Instant },
    Draining { deadline: Instant },
    Closing,
    Done,
}

/// Inputs fed into [`WriterLifecycle::step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriterInput {
    Poll {
        has_frame: bool,
        outbox: OutboxPhase,
    },
    SendOk,
    /// An in-flight send completed after the outbox closed, carrying the shared shutdown deadline.
    SendOkWhileClosing {
        deadline: Instant,
    },
    SendErr,
    BellClosed,
}

/// Next action for the writer task shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriterEffect {
    SendFrame,
    SendFrameUntil(Instant),
    SendKeepalive,
    PollAgain,
    WaitUntilOrBell(Instant),
    SendCloseUntil(Instant),
    Exit,
}

impl WriterLifecycle {
    /// Starts the writer in the active phase with its first keepalive deadline.
    pub(super) fn new(next_keepalive: Instant) -> Self {
        Self {
            state: WriterState::Active { next_keepalive },
        }
    }

    /// Advances the writer loop by one input and returns its next effect.
    pub(super) fn step(
        &mut self,
        input: WriterInput,
        now: Instant,
        keepalive_interval: Duration,
        close_timeout: Duration,
    ) -> WriterEffect {
        let (next, effect) =
            step_writer(self.state, input, now, keepalive_interval, close_timeout);
        self.state = next;
        effect
    }
}

fn step_writer(
    state: WriterState,
    input: WriterInput,
    now: Instant,
    keepalive_interval: Duration,
    close_timeout: Duration,
) -> (WriterState, WriterEffect) {
    match (state, input) {
        (WriterState::Active { next_keepalive }, WriterInput::Poll { has_frame, outbox }) => {
            match (has_frame, outbox) {
                (true, OutboxPhase::Open) => (
                    WriterState::Active { next_keepalive },
                    WriterEffect::SendFrame,
                ),
                (true, OutboxPhase::Closed) => {
                    let deadline = now + close_timeout;
                    (
                        WriterState::Draining { deadline },
                        WriterEffect::SendFrameUntil(deadline),
                    )
                }
                (false, OutboxPhase::Closed) => (
                    WriterState::Closing,
                    WriterEffect::SendCloseUntil(now + close_timeout),
                ),
                (false, OutboxPhase::Open) => {
                    if now >= next_keepalive {
                        (
                            WriterState::Active {
                                next_keepalive: now + keepalive_interval,
                            },
                            WriterEffect::SendKeepalive,
                        )
                    } else {
                        (
                            WriterState::Active { next_keepalive },
                            WriterEffect::WaitUntilOrBell(next_keepalive),
                        )
                    }
                }
            }
        }
        (active @ WriterState::Active { .. }, WriterInput::SendOk) => {
            (active, WriterEffect::PollAgain)
        }
        (WriterState::Active { .. }, WriterInput::SendOkWhileClosing { deadline }) => {
            if now >= deadline {
                (WriterState::Done, WriterEffect::Exit)
            } else {
                (WriterState::Draining { deadline }, WriterEffect::PollAgain)
            }
        }
        (WriterState::Active { .. }, WriterInput::SendErr) => {
            (WriterState::Done, WriterEffect::Exit)
        }
        (WriterState::Active { .. }, WriterInput::BellClosed) => (
            WriterState::Closing,
            WriterEffect::SendCloseUntil(now + close_timeout),
        ),
        (
            WriterState::Draining { deadline },
            WriterInput::Poll {
                has_frame: true,
                outbox: OutboxPhase::Open | OutboxPhase::Closed,
            },
        ) => {
            if now >= deadline {
                (WriterState::Done, WriterEffect::Exit)
            } else {
                (
                    WriterState::Draining { deadline },
                    WriterEffect::SendFrameUntil(deadline),
                )
            }
        }
        (
            WriterState::Draining { deadline },
            WriterInput::Poll {
                has_frame: false,
                outbox: OutboxPhase::Open | OutboxPhase::Closed,
            },
        )
        | (WriterState::Draining { deadline }, WriterInput::BellClosed) => {
            if now >= deadline {
                (WriterState::Done, WriterEffect::Exit)
            } else {
                (WriterState::Closing, WriterEffect::SendCloseUntil(deadline))
            }
        }
        (draining @ WriterState::Draining { .. }, WriterInput::SendOk) => {
            (draining, WriterEffect::PollAgain)
        }
        (
            WriterState::Draining { deadline: existing },
            WriterInput::SendOkWhileClosing { deadline },
        ) => {
            let deadline = existing.min(deadline);
            if now >= deadline {
                (WriterState::Done, WriterEffect::Exit)
            } else {
                (WriterState::Draining { deadline }, WriterEffect::PollAgain)
            }
        }
        (WriterState::Draining { .. }, WriterInput::SendErr) => {
            (WriterState::Done, WriterEffect::Exit)
        }
        (WriterState::Closing, WriterInput::Poll { .. })
        | (WriterState::Closing, WriterInput::SendOk)
        | (WriterState::Closing, WriterInput::SendOkWhileClosing { .. })
        | (WriterState::Closing, WriterInput::SendErr)
        | (WriterState::Closing, WriterInput::BellClosed) => {
            (WriterState::Done, WriterEffect::Exit)
        }
        (WriterState::Done, WriterInput::Poll { .. })
        | (WriterState::Done, WriterInput::SendOk)
        | (WriterState::Done, WriterInput::SendOkWhileClosing { .. })
        | (WriterState::Done, WriterInput::SendErr)
        | (WriterState::Done, WriterInput::BellClosed) => (WriterState::Done, WriterEffect::Exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRAIN: Duration = Duration::from_secs(2);
    const KEEPALIVE: Duration = Duration::from_secs(10);

    fn t0() -> Instant {
        Instant::from_std(std::time::Instant::now())
    }

    #[test]
    fn tunnel_shutdown_drains_writer_and_makes_drop_a_noop() {
        let now = t0();
        let mut lc = TunnelLifecycle::new();

        assert_eq!(
            lc.step(TunnelEvent::ShutdownRequested, now, DRAIN),
            vec![
                TunnelEffect::SignalShutdown,
                TunnelEffect::AbortAllSessions,
                TunnelEffect::CloseOutbox,
            ]
        );
        // Duplicate/stale events while stopping the reader are ignored.
        assert!(lc.step(TunnelEvent::ShutdownRequested, now, DRAIN).is_empty());
        assert!(lc.step(TunnelEvent::DrainTimeout, now, DRAIN).is_empty());

        let deadline = now + DRAIN;
        assert_eq!(
            lc.step(TunnelEvent::ReaderExited, now, DRAIN),
            vec![
                TunnelEffect::AbortAllSessions,
                TunnelEffect::CloseOutbox,
                TunnelEffect::AwaitWriterUntil(deadline),
            ]
        );
        // Stale events while draining are ignored.
        assert!(lc.step(TunnelEvent::ShutdownRequested, now, DRAIN).is_empty());
        assert!(lc.step(TunnelEvent::ReaderExited, now, DRAIN).is_empty());

        assert!(lc.step(TunnelEvent::WriterExited, now, DRAIN).is_empty());
        assert_eq!(lc.state, TunnelState::Closed);

        // Every event is a no-op once Closed.
        for event in [
            TunnelEvent::ShutdownRequested,
            TunnelEvent::ReaderExited,
            TunnelEvent::WriterExited,
            TunnelEvent::DrainTimeout,
            TunnelEvent::HandleDropped,
        ] {
            assert!(lc.step(event, now + DRAIN, DRAIN).is_empty());
        }
    }

    #[test]
    fn tunnel_drain_timeout_rearms_before_deadline_and_aborts_at_deadline() {
        let now = t0();
        let mut lc = TunnelLifecycle::new();
        assert!(lc.step(TunnelEvent::DrainTimeout, now, DRAIN).is_empty());

        let deadline = now + DRAIN;
        let _ = lc.step(TunnelEvent::ReaderExited, now, DRAIN);

        assert_eq!(
            lc.step(TunnelEvent::DrainTimeout, now + Duration::from_secs(1), DRAIN),
            vec![TunnelEffect::AwaitWriterUntil(deadline)]
        );
        assert_eq!(
            lc.step(TunnelEvent::DrainTimeout, deadline, DRAIN),
            vec![TunnelEffect::AbortWriter]
        );
        assert_eq!(lc.state, TunnelState::Closed);
    }

    #[test]
    fn tunnel_drop_aborts_live_tasks_from_every_non_terminal_state() {
        let now = t0();

        let mut running = TunnelLifecycle::new();
        assert_eq!(
            running.step(TunnelEvent::HandleDropped, now, DRAIN),
            vec![
                TunnelEffect::SignalShutdown,
                TunnelEffect::AbortAllSessions,
                TunnelEffect::CloseOutbox,
                TunnelEffect::AbortReader,
                TunnelEffect::AbortWriter,
            ]
        );
        assert_eq!(running.state, TunnelState::Closed);

        let mut stopping = TunnelLifecycle::new();
        assert_eq!(
            stopping.step(TunnelEvent::WriterExited, now, DRAIN),
            vec![
                TunnelEffect::SignalShutdown,
                TunnelEffect::AbortAllSessions,
                TunnelEffect::CloseOutbox,
            ]
        );
        assert!(stopping.step(TunnelEvent::WriterExited, now, DRAIN).is_empty());
        assert_eq!(
            stopping.step(TunnelEvent::HandleDropped, now, DRAIN),
            vec![
                TunnelEffect::SignalShutdown,
                TunnelEffect::AbortAllSessions,
                TunnelEffect::CloseOutbox,
                TunnelEffect::AbortReader,
                TunnelEffect::AbortWriter,
            ]
        );
        assert_eq!(stopping.state, TunnelState::Closed);

        let mut draining = TunnelLifecycle::new();
        let _ = draining.step(TunnelEvent::ReaderExited, now, DRAIN);
        assert_eq!(
            draining.step(TunnelEvent::HandleDropped, now, DRAIN),
            vec![TunnelEffect::CloseOutbox, TunnelEffect::AbortWriter]
        );
        assert_eq!(draining.state, TunnelState::Closed);
    }

    #[test]
    fn writer_checks_closed_outbox_before_due_keepalive() {
        let now = t0();
        let mut writer = WriterLifecycle::new(now);

        assert_eq!(
            writer.step(
                WriterInput::Poll {
                    has_frame: false,
                    outbox: OutboxPhase::Closed,
                },
                now + KEEPALIVE,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::SendCloseUntil(now + KEEPALIVE + DRAIN)
        );
        assert_eq!(
            writer.step(WriterInput::SendOk, now + KEEPALIVE, KEEPALIVE, DRAIN),
            WriterEffect::Exit
        );
        assert_eq!(writer.state, WriterState::Done);
    }

    #[test]
    fn writer_drains_queued_frames_before_closing_and_handles_keepalive() {
        let now = t0();
        let mut writer = WriterLifecycle::new(now + KEEPALIVE);

        assert_eq!(
            writer.step(
                WriterInput::Poll {
                    has_frame: false,
                    outbox: OutboxPhase::Open,
                },
                now,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::WaitUntilOrBell(now + KEEPALIVE)
        );
        assert_eq!(
            writer.step(
                WriterInput::Poll {
                    has_frame: false,
                    outbox: OutboxPhase::Open,
                },
                now + KEEPALIVE,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::SendKeepalive
        );
        assert_eq!(
            writer.step(WriterInput::SendOk, now + KEEPALIVE, KEEPALIVE, DRAIN),
            WriterEffect::PollAgain
        );
        // Queued frame still drains under one shared deadline even after the outbox closes.
        let drain_start = now + KEEPALIVE * 2;
        let drain_deadline = drain_start + DRAIN;
        assert_eq!(
            writer.step(
                WriterInput::Poll {
                    has_frame: true,
                    outbox: OutboxPhase::Closed,
                },
                drain_start,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::SendFrameUntil(drain_deadline)
        );
        assert_eq!(
            writer.step(
                WriterInput::SendOk,
                drain_start + Duration::from_secs(1),
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::PollAgain
        );
        assert_eq!(
            writer.step(
                WriterInput::Poll {
                    has_frame: false,
                    outbox: OutboxPhase::Closed,
                },
                drain_start + Duration::from_secs(1),
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::SendCloseUntil(drain_deadline)
        );
        assert_eq!(
            writer.step(WriterInput::SendErr, drain_deadline, KEEPALIVE, DRAIN),
            WriterEffect::Exit
        );

        // Once the drain deadline elapses, remaining queued frames are dropped and writer exits.
        let mut expired = WriterLifecycle::new(now + KEEPALIVE);
        assert_eq!(
            expired.step(
                WriterInput::Poll {
                    has_frame: true,
                    outbox: OutboxPhase::Closed,
                },
                now,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::SendFrameUntil(now + DRAIN)
        );
        assert_eq!(
            expired.step(WriterInput::SendOk, now + DRAIN, KEEPALIVE, DRAIN),
            WriterEffect::PollAgain
        );
        assert_eq!(
            expired.step(
                WriterInput::Poll {
                    has_frame: true,
                    outbox: OutboxPhase::Closed,
                },
                now + DRAIN,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::Exit
        );
    }

    #[test]
    fn writer_handles_send_err_bell_closed_and_terminal_inputs() {
        let now = t0();

        let mut on_err = WriterLifecycle::new(now + KEEPALIVE);
        assert_eq!(
            on_err.step(WriterInput::SendErr, now, KEEPALIVE, DRAIN),
            WriterEffect::Exit
        );
        for input in [
            WriterInput::Poll {
                has_frame: true,
                outbox: OutboxPhase::Open,
            },
            WriterInput::SendOk,
            WriterInput::SendOkWhileClosing {
                deadline: now + DRAIN,
            },
            WriterInput::SendErr,
            WriterInput::BellClosed,
        ] {
            assert_eq!(
                on_err.step(input, now, KEEPALIVE, DRAIN),
                WriterEffect::Exit
            );
        }

        let mut on_bell = WriterLifecycle::new(now + KEEPALIVE);
        assert_eq!(
            on_bell.step(WriterInput::BellClosed, now, KEEPALIVE, DRAIN),
            WriterEffect::SendCloseUntil(now + DRAIN)
        );
        assert_eq!(
            on_bell.step(WriterInput::BellClosed, now, KEEPALIVE, DRAIN),
            WriterEffect::Exit
        );
    }

    #[test]
    fn writer_carries_single_deadline_across_closing_send_and_drain() {
        let now = t0();
        let deadline = now + DRAIN;
        let almost_due = deadline - Duration::from_millis(10);

        let mut writer = WriterLifecycle::new(now + KEEPALIVE);
        assert_eq!(
            writer.step(
                WriterInput::Poll {
                    has_frame: true,
                    outbox: OutboxPhase::Open,
                },
                now,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::SendFrame
        );
        // Completing just before `deadline` must preserve `deadline` rather than resetting to
        // `almost_due + DRAIN` on the subsequent drain or close poll.
        assert_eq!(
            writer.step(
                WriterInput::SendOkWhileClosing { deadline },
                almost_due,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::PollAgain
        );
        assert_eq!(
            writer.step(
                WriterInput::Poll {
                    has_frame: true,
                    outbox: OutboxPhase::Closed,
                },
                almost_due,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::SendFrameUntil(deadline)
        );
        // A later deadline reported while already draining must not extend the original deadline.
        let later = deadline - Duration::from_millis(5);
        assert_eq!(
            writer.step(
                WriterInput::SendOkWhileClosing {
                    deadline: deadline + DRAIN,
                },
                later,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::PollAgain
        );
        assert_eq!(
            writer.step(
                WriterInput::Poll {
                    has_frame: false,
                    outbox: OutboxPhase::Closed,
                },
                later,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::SendCloseUntil(deadline)
        );

        // Completing at or after `deadline` exits immediately without starting a close frame.
        let mut expired = WriterLifecycle::new(now + KEEPALIVE);
        assert_eq!(
            expired.step(
                WriterInput::SendOkWhileClosing { deadline },
                deadline,
                KEEPALIVE,
                DRAIN,
            ),
            WriterEffect::Exit
        );
    }
}
