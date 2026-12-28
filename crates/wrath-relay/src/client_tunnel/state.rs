//! Pure, sealed session state machine for [`super::ClientTunnel`].
//!
//! Moving the Noise transport, open stream id set, and next stream id exclusively inside the
//! private `State::Open` variant makes post-close stream registration and post-close sealing
//! unrepresentable. Live stream channel senders stay owned by the session task shell; this reducer
//! emits [`TunnelEffect::ReleaseStream`] and [`TunnelEffect::ReleaseAllStreams`] so the shell can
//! publish the updated [`TunnelSnapshot`] before dropping any sender and waking callers.

use std::collections::HashSet;
use std::num::NonZeroU32;

use super::STREAM_ABANDONED_REASON;
use crate::crypto::NoiseTransport;
use crate::error::RelayError;
use crate::wire::{self, HttpRequestHead, TunnelMessage};

/// Immutable snapshot of tunnel liveness and counters published to concurrent readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TunnelSnapshot {
    pub(super) closed: bool,
    pub(super) open_streams: usize,
    pub(super) unknown_stream_frames: u64,
    pub(super) dropped_stream_frames: u64,
}

struct OpenState {
    channel: NoiseTransport,
    streams: HashSet<u32>,
    next_stream_id: NonZeroU32,
}

enum State {
    Open(Box<OpenState>),
    Closed,
}

/// Sealed client tunnel state owned by the single session task.
pub(super) struct TunnelCore {
    state: State,
    max_streams: usize,
    unknown_stream_frames: u64,
    dropped_stream_frames: u64,
}

/// Why the session task shell could not deliver a [`TunnelEffect::Deliver`] message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeliveryFailure {
    Full,
    Closed,
}

/// Events processed by [`TunnelCore::step`].
pub(super) enum TunnelEvent {
    OpenRequest {
        head: HttpRequestHead,
    },
    AbandonStream {
        stream_id: u32,
    },
    InboundFrame(Vec<u8>),
    StreamDeliveryFailed {
        stream_id: u32,
        reason: DeliveryFailure,
    },
    WriterFailed(RelayError),
    Close(RelayError),
}

/// Effects returned by [`TunnelCore::step`] for the session task shell to execute.
#[derive(Debug)]
pub(super) enum TunnelEffect {
    SendSealed(Vec<u8>),
    Deliver {
        stream_id: u32,
        message: TunnelMessage,
        terminal: bool,
    },
    ReleaseStream {
        stream_id: u32,
    },
    ReleaseAllStreams,
    RequestOpened(Result<u32, RelayError>),
    SignalShutdown,
    LogClosed(RelayError),
    LogStreamOverflow { stream_id: u32 },
}

enum StepOutcome {
    Effects(Vec<TunnelEffect>),
    Close(RelayError),
}

impl TunnelCore {
    /// Creates an open tunnel core with the given Noise transport and concurrent stream bound.
    pub(super) fn new(channel: NoiseTransport, max_streams: usize) -> Self {
        Self {
            state: State::Open(Box::new(OpenState {
                channel,
                streams: HashSet::new(),
                next_stream_id: NonZeroU32::MIN,
            })),
            max_streams,
            unknown_stream_frames: 0,
            dropped_stream_frames: 0,
        }
    }

    /// Returns a copyable snapshot of the current phase and counters.
    pub(super) fn snapshot(&self) -> TunnelSnapshot {
        let (closed, open_streams) = match &self.state {
            State::Open(open) => (false, open.streams.len()),
            State::Closed => (true, 0),
        };
        TunnelSnapshot {
            closed,
            open_streams,
            unknown_stream_frames: self.unknown_stream_frames,
            dropped_stream_frames: self.dropped_stream_frames,
        }
    }

    /// Advances the session by one event, handling every `(State, TunnelEvent)` pair explicitly.
    pub(super) fn step(&mut self, event: TunnelEvent) -> Vec<TunnelEffect> {
        let outcome = match (&mut self.state, event) {
            (State::Open(open), TunnelEvent::OpenRequest { head }) => {
                StepOutcome::Effects(open_request(open, self.max_streams, head))
            }
            (State::Open(open), TunnelEvent::AbandonStream { stream_id }) => {
                let mut effects = Vec::new();
                if open.streams.remove(&stream_id) {
                    effects.push(TunnelEffect::ReleaseStream { stream_id });
                }
                let reset = TunnelMessage::StreamReset {
                    stream_id,
                    reason: STREAM_ABANDONED_REASON.to_string(),
                };
                if let Ok(frame) = open.channel.seal_message(&reset) {
                    effects.push(TunnelEffect::SendSealed(frame));
                }
                StepOutcome::Effects(effects)
            }
            (State::Open(open), TunnelEvent::InboundFrame(frame)) => {
                match open.channel.open_message(&frame) {
                    Err(err) => StepOutcome::Close(err),
                    Ok(message) => dispatch_inbound(
                        &mut open.streams,
                        &mut self.unknown_stream_frames,
                        message,
                    ),
                }
            }
            (State::Open(open), TunnelEvent::StreamDeliveryFailed { stream_id, reason }) => {
                let mut effects = Vec::new();
                if open.streams.remove(&stream_id) {
                    effects.push(TunnelEffect::ReleaseStream { stream_id });
                }
                match reason {
                    DeliveryFailure::Full => {
                        self.dropped_stream_frames = self.dropped_stream_frames.saturating_add(1);
                        effects.push(TunnelEffect::LogStreamOverflow { stream_id });
                    }
                    DeliveryFailure::Closed => {}
                }
                StepOutcome::Effects(effects)
            }
            (State::Open(_), TunnelEvent::WriterFailed(err))
            | (State::Open(_), TunnelEvent::Close(err)) => StepOutcome::Close(err),

            (State::Closed, TunnelEvent::OpenRequest { .. }) => {
                StepOutcome::Effects(vec![TunnelEffect::RequestOpened(Err(
                    RelayError::RelayClosed("tunnel is closed".to_string()),
                ))])
            }
            (State::Closed, TunnelEvent::AbandonStream { .. })
            | (State::Closed, TunnelEvent::InboundFrame(_))
            | (State::Closed, TunnelEvent::StreamDeliveryFailed { .. })
            | (State::Closed, TunnelEvent::WriterFailed(_))
            | (State::Closed, TunnelEvent::Close(_)) => StepOutcome::Effects(Vec::new()),
        };

        match outcome {
            StepOutcome::Effects(effects) => effects,
            StepOutcome::Close(reason) => {
                // Dropping `OpenState` discards only the Noise transport and stream id set; the
                // shell releases live senders after publishing the closed snapshot.
                self.state = State::Closed;
                vec![
                    TunnelEffect::ReleaseAllStreams,
                    TunnelEffect::SignalShutdown,
                    TunnelEffect::LogClosed(reason),
                ]
            }
        }
    }
}

fn open_request(
    open: &mut OpenState,
    max_streams: usize,
    head: HttpRequestHead,
) -> Vec<TunnelEffect> {
    if open.streams.len() >= max_streams {
        return vec![TunnelEffect::RequestOpened(Err(
            RelayError::TooManyStreams(max_streams),
        ))];
    }
    // Since `streams.len() < max_streams` (and `max_streams < u32::MAX`), at most `max_streams`
    // probes are guaranteed to find a vacant id.
    let mut chosen = None;
    for _ in 0..max_streams {
        let candidate = advance_stream_id(&mut open.next_stream_id);
        if !open.streams.contains(&candidate) {
            chosen = Some(candidate);
            break;
        }
    }
    let Some(stream_id) = chosen else {
        return vec![TunnelEffect::RequestOpened(Err(
            RelayError::TooManyStreams(max_streams),
        ))];
    };

    let message = TunnelMessage::HttpRequest { stream_id, head };
    match open.channel.seal_message(&message) {
        Ok(frame) => {
            open.streams.insert(stream_id);
            vec![
                TunnelEffect::SendSealed(frame),
                TunnelEffect::RequestOpened(Ok(stream_id)),
            ]
        }
        Err(err) => vec![TunnelEffect::RequestOpened(Err(err))],
    }
}

fn dispatch_inbound(
    streams: &mut HashSet<u32>,
    unknown_stream_frames: &mut u64,
    message: TunnelMessage,
) -> StepOutcome {
    let terminal = matches!(
        message,
        TunnelMessage::HttpResponseEnd { .. } | TunnelMessage::StreamReset { .. }
    );
    let stream_id = match message {
        TunnelMessage::HttpResponseHead { stream_id, .. }
        | TunnelMessage::HttpResponseBody { stream_id, .. }
        | TunnelMessage::HttpResponseEnd { stream_id }
        | TunnelMessage::StreamReset { stream_id, .. } => stream_id,
        TunnelMessage::Goodbye { reason } => {
            return StepOutcome::Close(RelayError::RelayClosed(wire::sanitize_untrusted_text(
                &reason,
            )));
        }
        TunnelMessage::HttpRequest { .. } => {
            return StepOutcome::Close(RelayError::InvalidMessage(
                "hub sent an http request on the client tunnel".to_string(),
            ));
        }
    };

    let present = if terminal {
        streams.remove(&stream_id)
    } else {
        streams.contains(&stream_id)
    };
    if !present {
        *unknown_stream_frames = unknown_stream_frames.saturating_add(1);
        return StepOutcome::Effects(Vec::new());
    }
    StepOutcome::Effects(vec![TunnelEffect::Deliver {
        stream_id,
        message,
        terminal,
    }])
}

fn advance_stream_id(next: &mut NonZeroU32) -> u32 {
    let candidate = next.get();
    *next = next.checked_add(1).unwrap_or(NonZeroU32::MIN);
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{DeviceKeypair, HubKeypair, NoiseInitiator, NoiseResponder};

    fn transport_pair() -> (NoiseTransport, NoiseTransport) {
        let hub = HubKeypair::generate().expect("csprng");
        let device = DeviceKeypair::generate().expect("csprng");
        let mut initiator =
            NoiseInitiator::new(&hub.x25519_public_key(), &device).expect("initiator");
        let mut responder = NoiseResponder::new(hub.noise()).expect("responder");
        let m1 = initiator.write_message_1().expect("m1");
        responder.read_message_1(&m1).expect("r1");
        let m2 = responder.write_message_2().expect("m2");
        initiator.read_message_2(&m2).expect("r2");
        let m3 = initiator.write_message_3().expect("m3");
        responder.read_message_3(&m3).expect("r3");
        (
            initiator.finish().expect("client"),
            responder.finish().expect("hub"),
        )
    }

    fn get_head() -> HttpRequestHead {
        HttpRequestHead::new("GET", "/v1/paths", Vec::new(), b"")
    }

    fn opened_result(effects: Vec<TunnelEffect>) -> (bool, Result<u32, RelayError>) {
        let mut sealed = false;
        let mut result = None;
        for effect in effects {
            match effect {
                TunnelEffect::SendSealed(_) => sealed = true,
                TunnelEffect::RequestOpened(res) => result = Some(res),
                other => panic!("unexpected effect: {other:?}"),
            }
        }
        (sealed, result.expect("RequestOpened emitted"))
    }

    #[test]
    fn open_request_enforces_max_streams_and_wraps_ids() {
        let (client, _hub) = transport_pair();
        let mut core = TunnelCore::new(client, 2);
        if let State::Open(open) = &mut core.state {
            open.next_stream_id = NonZeroU32::MAX;
        }

        let (sealed, res1) = opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }));
        assert!(sealed);
        assert_eq!(res1.expect("first"), u32::MAX);

        let (sealed, res2) = opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }));
        assert!(sealed);
        assert_eq!(res2.expect("wraps to 1"), 1);
        assert_eq!(core.snapshot().open_streams, 2);

        // (max_streams + 1)-th request is rejected without sealing.
        let (sealed, res3) = opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }));
        assert!(!sealed);
        assert!(matches!(res3, Err(RelayError::TooManyStreams(2))));
        assert_eq!(core.snapshot().open_streams, 2);

        // Abandoning one slot emits a release effect, seals a reset, and frees room.
        let effects = core.step(TunnelEvent::AbandonStream {
            stream_id: u32::MAX,
        });
        assert!(matches!(
            effects.as_slice(),
            [
                TunnelEffect::ReleaseStream { stream_id },
                TunnelEffect::SendSealed(_),
            ] if *stream_id == u32::MAX
        ));
        assert_eq!(core.snapshot().open_streams, 1);

        let (sealed, res4) = opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }));
        assert!(sealed);
        assert_eq!(res4.expect("reopens"), 2);
    }

    #[test]
    fn close_emits_release_all_and_terminal_state_rejects_or_ignores_all_events() {
        let (client, _hub) = transport_pair();
        let mut core = TunnelCore::new(client, 4);

        let (_, res) = opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }));
        assert_eq!(res.expect("opened"), 1);

        let effects = core.step(TunnelEvent::Close(RelayError::RelayClosed(
            "bye".to_string(),
        )));
        assert!(matches!(
            effects.as_slice(),
            [
                TunnelEffect::ReleaseAllStreams,
                TunnelEffect::SignalShutdown,
                TunnelEffect::LogClosed(_),
            ]
        ));
        assert!(core.snapshot().closed);
        assert_eq!(core.snapshot().open_streams, 0);

        // Post-close OpenRequest is rejected without sealing.
        let (sealed, late_res) =
            opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }));
        assert!(!sealed);
        assert!(matches!(late_res, Err(RelayError::RelayClosed(_))));

        // Every other event is ignored in Closed.
        assert!(core
            .step(TunnelEvent::AbandonStream { stream_id: 1 })
            .is_empty());
        assert!(core.step(TunnelEvent::InboundFrame(vec![1, 2, 3])).is_empty());
        assert!(core
            .step(TunnelEvent::StreamDeliveryFailed {
                stream_id: 1,
                reason: DeliveryFailure::Full,
            })
            .is_empty());
        assert_eq!(core.snapshot().dropped_stream_frames, 0);
        assert!(core
            .step(TunnelEvent::WriterFailed(RelayError::RelayClosed(
                "again".to_string()
            )))
            .is_empty());
        assert!(core
            .step(TunnelEvent::Close(RelayError::RelayClosed(
                "again".to_string()
            )))
            .is_empty());
    }

    #[test]
    fn writer_failed_closes_and_emits_release_all() {
        let (client, _hub) = transport_pair();
        let mut core = TunnelCore::new(client, 2);
        let _ = core.step(TunnelEvent::OpenRequest { head: get_head() });

        let effects = core.step(TunnelEvent::WriterFailed(RelayError::ResourceExhausted(
            "full".to_string(),
        )));
        assert!(matches!(
            effects.as_slice(),
            [
                TunnelEffect::ReleaseAllStreams,
                TunnelEffect::SignalShutdown,
                TunnelEffect::LogClosed(_),
            ]
        ));
        assert!(core.snapshot().closed);
    }

    #[test]
    fn inbound_tracks_unknown_overflow_terminal_and_closes_on_bad_frames() {
        let (client, mut hub) = transport_pair();
        let mut core = TunnelCore::new(client, 4);

        // Unknown stream increments counter without closing.
        let unknown = hub
            .seal_message(&TunnelMessage::HttpResponseEnd { stream_id: 99 })
            .expect("seal");
        assert!(core.step(TunnelEvent::InboundFrame(unknown)).is_empty());
        assert_eq!(core.snapshot().unknown_stream_frames, 1);
        assert!(!core.snapshot().closed);

        // Inbound frames emit pure `Deliver` effects without owning or touching channel senders.
        let (_, res) = opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }));
        let id = res.expect("opened");
        let chunk1 = hub
            .seal_message(&TunnelMessage::HttpResponseBody {
                stream_id: id,
                data: b"a".to_vec(),
            })
            .expect("seal");
        let chunk2 = hub
            .seal_message(&TunnelMessage::HttpResponseBody {
                stream_id: id,
                data: b"b".to_vec(),
            })
            .expect("seal");
        let first = core.step(TunnelEvent::InboundFrame(chunk1));
        assert!(matches!(
            first.as_slice(),
            [TunnelEffect::Deliver { stream_id, terminal: false, .. }] if *stream_id == id
        ));
        let second = core.step(TunnelEvent::InboundFrame(chunk2));
        assert!(matches!(
            second.as_slice(),
            [TunnelEffect::Deliver { stream_id, terminal: false, .. }] if *stream_id == id
        ));
        assert_eq!(core.snapshot().dropped_stream_frames, 0);
        assert_eq!(core.snapshot().open_streams, 1);

        // Reporting a full queue from the shell emits `ReleaseStream` and increments the counter.
        let overflow = core.step(TunnelEvent::StreamDeliveryFailed {
            stream_id: id,
            reason: DeliveryFailure::Full,
        });
        assert!(matches!(
            overflow.as_slice(),
            [
                TunnelEffect::ReleaseStream { stream_id: rel },
                TunnelEffect::LogStreamOverflow { stream_id: log },
            ] if *rel == id && *log == id
        ));
        assert_eq!(core.snapshot().dropped_stream_frames, 1);
        assert_eq!(core.snapshot().open_streams, 0);

        // Reporting a closed receiver emits `ReleaseStream` without counting an overflow.
        let id_closed = opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }))
            .1
            .expect("opened");
        let closed_effects = core.step(TunnelEvent::StreamDeliveryFailed {
            stream_id: id_closed,
            reason: DeliveryFailure::Closed,
        });
        assert!(matches!(
            closed_effects.as_slice(),
            [TunnelEffect::ReleaseStream { stream_id }] if *stream_id == id_closed
        ));
        assert_eq!(core.snapshot().dropped_stream_frames, 1);
        assert_eq!(core.snapshot().open_streams, 0);

        // Terminal response frames remove the stream and emit a terminal `Deliver` for the shell.
        let id_end = opened_result(core.step(TunnelEvent::OpenRequest { head: get_head() }))
            .1
            .expect("opened");
        let end_frame = hub
            .seal_message(&TunnelMessage::HttpResponseEnd { stream_id: id_end })
            .expect("seal");
        let end_effects = core.step(TunnelEvent::InboundFrame(end_frame));
        assert!(matches!(
            end_effects.as_slice(),
            [TunnelEffect::Deliver { stream_id, terminal: true, .. }] if *stream_id == id_end
        ));
        assert_eq!(core.snapshot().open_streams, 0);

        // Tampered frame closes the tunnel and emits `ReleaseAllStreams`.
        let effects = core.step(TunnelEvent::InboundFrame(vec![0xde, 0xad]));
        assert!(matches!(
            effects.as_slice(),
            [
                TunnelEffect::ReleaseAllStreams,
                TunnelEffect::SignalShutdown,
                TunnelEffect::LogClosed(_),
            ]
        ));
        assert!(core.snapshot().closed);
    }

    #[test]
    fn seal_failure_does_not_leak_a_stream_slot() {
        let (client, _hub) = transport_pair();
        let mut core = TunnelCore::new(client, 2);
        let oversized = vec![b'x'; wire::MAX_FRAME_BYTES];
        let head = HttpRequestHead::new("POST", "/v1/big", Vec::new(), &oversized);
        let (sealed, res) = opened_result(core.step(TunnelEvent::OpenRequest { head }));
        assert!(!sealed);
        assert!(res.is_err());
        assert_eq!(core.snapshot().open_streams, 0);
        assert!(!core.snapshot().closed);
    }
}
