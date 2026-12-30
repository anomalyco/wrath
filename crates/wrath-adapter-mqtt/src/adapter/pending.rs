//! Bounded, lock-free buffer for inbound MQTT events drained while an outbound
//! operation is waiting on the broker.
//!
//! Draining must continue even when this buffer is full so a full inbound queue
//! cannot stall `eventloop.poll()` and deadlock the outbound request. On
//! overload, the oldest queued `Message` events are evicted (or an oversized
//! single message is dropped) and counted so the caller can mark health
//! degraded and refresh subscriptions once the backlog drains. Lifecycle events
//! (`Connected` and `Disconnected`) are never evicted for messages and are
//! coalesced to at most two entries (`[Disconnected, Connected]`).

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::time::Duration;

use wrath_adapter_sdk::wrath_core::{Delivery, EventKind, Subscription};

use crate::transport::{MqttMessage, MqttTransportEvent};

/// Minimum interval between overload-triggered subscription refreshes.
pub(super) const RESYNC_COOLDOWN: Duration = Duration::from_secs(5);

/// Next unit of work chosen by `MqttAdapter::run`.
pub(super) enum NextWork {
    Mqtt(MqttTransportEvent),
    Bus(Box<Delivery>),
    Resync,
}

/// Outcome of applying a single discovery config in `MqttAdapter::upsert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UpsertOutcome {
    /// Mounted (or updated) successfully.
    Mounted,
    /// Ignored by configuration or registry policy; safe to mark processed during recovery.
    Ignored,
    /// Failed while subscribing or mounting; must not be marked processed during recovery.
    Failed,
}

impl UpsertOutcome {
    pub(super) fn is_mounted(self) -> bool {
        matches!(self, Self::Mounted)
    }

    pub(super) fn is_processed(self) -> bool {
        !matches!(self, Self::Failed)
    }
}

/// Pops the next queued bus `Request`, immediately acknowledging ignored non-request deliveries
/// so self-emitted facts cannot consume the bus's turn while `pending` drains.
pub(super) fn pop_next_bus_request(bus_sub: &Subscription) -> Option<Delivery> {
    while let Some(delivery) = bus_sub.try_recv() {
        if matches!(delivery.event.kind, EventKind::Request { .. }) {
            return Some(delivery);
        }
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
    }
    None
}

/// Maximum number of queued inbound MQTT `Message` events while draining.
pub(super) const MAX_PENDING_MESSAGES: usize = 256;

/// Maximum combined `topic + payload` bytes across queued `Message` events (4 MiB).
pub(super) const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;

/// Bounds for the retained-message digest table kept only while recovering from overflow.
const MIN_SEEN_RETAINED: usize = 4_096;
const MAX_SEEN_RETAINED: usize = 65_536;
/// Retained topics tracked per configured device (discovery config plus state/availability).
const SEEN_RETAINED_PER_THING: usize = 8;

/// Matches `LinkHealth`'s disconnect reason cap so a huge error string cannot bloat memory.
const MAX_DISCONNECT_REASON_CHARS: usize = 300;

fn message_bytes(msg: &MqttMessage) -> usize {
    msg.topic.len().saturating_add(msg.payload.len())
}

/// Digest captured before handling a message while overflow recovery is active.
#[derive(Debug, Clone, Copy)]
pub(super) struct ObservedMessage {
    topic: u128,
    retained_payload: Option<u128>,
}

#[derive(Debug)]
pub(super) struct PendingEvents {
    queue: VecDeque<MqttTransportEvent>,
    messages: usize,
    bytes: usize,
    max_messages: usize,
    max_bytes: usize,
    dropped_messages: usize,
    /// Active after any drop until the caller completes a clean refresh and drains `queue`.
    recovering: bool,
    /// Keyed 128-bit `topic -> payload` digests of retained messages already processed during the
    /// current overflow recovery, so a broker replaying retained messages in stable order cannot
    /// repeatedly evict earlier unseen ones. Cleared once recovery ends or the session resets.
    seen_retained: HashMap<u128, u128>,
    max_seen_retained: usize,
    hashers: (RandomState, RandomState),
}

impl Default for PendingEvents {
    fn default() -> Self {
        Self::new(MAX_PENDING_MESSAGES, MAX_PENDING_BYTES)
    }
}

impl PendingEvents {
    pub(super) fn new(max_messages: usize, max_bytes: usize) -> Self {
        Self::with_seen_limit(max_messages, max_bytes, MIN_SEEN_RETAINED)
    }

    pub(super) fn for_max_things(max_mounted_things: usize) -> Self {
        let max_seen_retained = max_mounted_things
            .saturating_mul(SEEN_RETAINED_PER_THING)
            .clamp(MIN_SEEN_RETAINED, MAX_SEEN_RETAINED);
        Self::with_seen_limit(MAX_PENDING_MESSAGES, MAX_PENDING_BYTES, max_seen_retained)
    }

    fn with_seen_limit(max_messages: usize, max_bytes: usize, max_seen_retained: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            messages: 0,
            bytes: 0,
            max_messages,
            max_bytes,
            dropped_messages: 0,
            recovering: false,
            seen_retained: HashMap::new(),
            max_seen_retained,
            hashers: (RandomState::new(), RandomState::new()),
        }
    }

    fn digest_bytes(&self, bytes: &[u8]) -> u128 {
        let hi = u128::from(self.hashers.0.hash_one(bytes));
        let lo = u128::from(self.hashers.1.hash_one(bytes));
        (hi << 64) | lo
    }

    pub(super) fn push(&mut self, ev: MqttTransportEvent) {
        match ev {
            MqttTransportEvent::Message(msg) => {
                if self.recovering {
                    let topic_key = self.digest_bytes(msg.topic.as_bytes());
                    if msg.retain {
                        let payload_key = self.digest_bytes(&msg.payload);
                        if self.seen_retained.get(&topic_key) == Some(&payload_key) {
                            return;
                        }
                    }
                    // A live publish or changed retained value supersedes the recorded digest so
                    // a later replay cannot skip the topic if this message is evicted.
                    self.seen_retained.remove(&topic_key);
                }
                let size = message_bytes(&msg);
                if self.max_messages == 0 || size > self.max_bytes {
                    self.dropped_messages = self.dropped_messages.saturating_add(1);
                    self.recovering = true;
                    return;
                }
                while self.messages >= self.max_messages
                    || self.bytes.saturating_add(size) > self.max_bytes
                {
                    if !self.evict_oldest_message() {
                        break;
                    }
                }
                self.messages += 1;
                self.bytes += size;
                self.queue.push_back(MqttTransportEvent::Message(msg));
            }
            MqttTransportEvent::Disconnected { reason } => {
                // Supersede any unprocessed `Connected` or earlier `Disconnected`
                // while keeping queued messages in arrival order.
                self.finish_recovery();
                self.queue
                    .retain(|item| matches!(item, MqttTransportEvent::Message(_)));
                let reason = reason.chars().take(MAX_DISCONNECT_REASON_CHARS).collect();
                self.queue
                    .push_back(MqttTransportEvent::Disconnected { reason });
            }
            MqttTransportEvent::Connected => {
                // Keep at most one preceding `Disconnected` and the latest `Connected`.
                self.finish_recovery();
                self.queue
                    .retain(|item| !matches!(item, MqttTransportEvent::Connected));
                self.queue.push_back(MqttTransportEvent::Connected);
            }
        }
    }

    pub(super) fn pop_front(&mut self) -> Option<MqttTransportEvent> {
        let ev = self.queue.pop_front()?;
        if let MqttTransportEvent::Message(ref msg) = ev {
            self.messages -= 1;
            self.bytes -= message_bytes(msg);
        }
        Some(ev)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub(super) fn take_dropped(&mut self) -> usize {
        std::mem::take(&mut self.dropped_messages)
    }

    /// Captures a message's recovery digest before handing it to the adapter.
    /// Returns `None` outside overflow recovery so steady-state traffic does no hashing.
    pub(super) fn observe_key(&self, msg: &MqttMessage) -> Option<ObservedMessage> {
        if !self.recovering {
            return None;
        }
        Some(ObservedMessage {
            topic: self.digest_bytes(msg.topic.as_bytes()),
            retained_payload: msg.retain.then(|| self.digest_bytes(&msg.payload)),
        })
    }

    /// Records a message that finished processing during overflow recovery so identical retained
    /// replays on the next refresh are skipped instead of evicting earlier unseen messages.
    pub(super) fn record_processed(&mut self, observed: Option<ObservedMessage>) {
        let (true, Some(observed)) = (self.recovering, observed) else {
            return;
        };
        match observed.retained_payload {
            Some(payload) => {
                if self.seen_retained.len() < self.max_seen_retained
                    || self.seen_retained.contains_key(&observed.topic)
                {
                    self.seen_retained.insert(observed.topic, payload);
                }
            }
            None => {
                self.seen_retained.remove(&observed.topic);
            }
        }
    }

    /// Ends overflow recovery and releases recorded retained-message digests.
    pub(super) fn finish_recovery(&mut self) {
        if !self.recovering && self.seen_retained.is_empty() {
            return;
        }
        self.recovering = false;
        self.seen_retained.clear();
        self.seen_retained.shrink_to_fit();
    }

    fn evict_oldest_message(&mut self) -> bool {
        // At most two lifecycle events can ever sit in `queue`, so `pos <= 2`.
        let Some(pos) = self
            .queue
            .iter()
            .position(|item| matches!(item, MqttTransportEvent::Message(_)))
        else {
            return false;
        };
        if let Some(MqttTransportEvent::Message(evicted)) = self.queue.remove(pos) {
            self.messages -= 1;
            self.bytes -= message_bytes(&evicted);
            self.dropped_messages = self.dropped_messages.saturating_add(1);
            self.recovering = true;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(topic: &str, payload: &[u8]) -> MqttTransportEvent {
        MqttTransportEvent::Message(MqttMessage::new(topic, payload.to_vec()))
    }

    #[test]
    fn bounds_message_count_and_evicts_oldest() {
        let mut pending = PendingEvents::new(2, 1024);
        pending.push(msg("t", b"1"));
        pending.push(msg("t", b"2"));
        pending.push(msg("t", b"3"));
        pending.push(msg("t", b"4"));

        assert_eq!(pending.messages, 2);
        assert_eq!(pending.bytes, 4);
        assert_eq!(pending.take_dropped(), 2);
        assert_eq!(pending.take_dropped(), 0);
        assert_eq!(pending.pop_front(), Some(msg("t", b"3")));
        assert_eq!(pending.pop_front(), Some(msg("t", b"4")));
        assert!(pending.is_empty());
        assert_eq!(pending.bytes, 0);
    }

    #[test]
    fn bounds_message_bytes_and_drops_oversized_single_message() {
        let mut pending = PendingEvents::new(16, 10);
        pending.push(msg("a", b"1234")); // 5 bytes
        pending.push(msg("b", b"5678")); // 5 bytes (total 10)
        pending.push(msg("c", b"901234")); // 7 bytes -> evicts a and b
        assert_eq!(pending.messages, 1);
        assert_eq!(pending.bytes, 7);
        assert_eq!(pending.take_dropped(), 2);

        // A single message larger than `max_bytes` is dropped without evicting `c`.
        pending.push(msg("d", b"0123456789")); // 11 bytes > 10
        assert_eq!(pending.messages, 1);
        assert_eq!(pending.bytes, 7);
        assert_eq!(pending.take_dropped(), 1);
        assert_eq!(pending.pop_front(), Some(msg("c", b"901234")));
        assert_eq!(pending.bytes, 0);
    }

    #[test]
    fn preserves_and_coalesces_lifecycle_events_under_flap_and_overload() {
        let mut pending = PendingEvents::new(1, 64);
        for i in 0..20 {
            pending.push(MqttTransportEvent::Disconnected {
                reason: format!("drop-{i}-{}", "x".repeat(400)),
            });
            pending.push(MqttTransportEvent::Connected);
            pending.push(msg("s", &[i as u8]));
        }

        // At most 2 lifecycle events + 1 message remain, regardless of flap count.
        assert_eq!(pending.queue.len(), 3);
        assert_eq!(pending.messages, 1);
        assert_eq!(pending.take_dropped(), 19);

        match pending.pop_front() {
            Some(MqttTransportEvent::Disconnected { reason }) => {
                assert!(reason.starts_with("drop-19-"));
                assert_eq!(reason.chars().count(), MAX_DISCONNECT_REASON_CHARS);
            }
            other => panic!("expected Disconnected, got {other:?}"),
        }
        assert_eq!(pending.pop_front(), Some(MqttTransportEvent::Connected));
        assert_eq!(pending.pop_front(), Some(msg("s", &[19])));
        assert!(pending.is_empty());
    }

    #[test]
    fn recovery_skips_processed_retained_replays_and_keeps_changed_or_live_messages() {
        let retained = |topic: &str, payload: &[u8]| {
            MqttTransportEvent::Message(MqttMessage::new(topic, payload.to_vec()).with_retain(true))
        };
        let mut pending = PendingEvents::with_seen_limit(2, 1024, 16);

        // Pass 1: 5 retained messages in stable order -> keeps d3, d4; drops d0..d2.
        for i in 0..5 {
            pending.push(retained(&format!("d{i}"), b"v1"));
        }
        assert_eq!(pending.take_dropped(), 3);
        let mut seen = Vec::new();
        while let Some(MqttTransportEvent::Message(m)) = pending.pop_front() {
            let key = pending.observe_key(&m);
            seen.push(m.topic);
            pending.record_processed(key);
        }
        assert_eq!(seen, vec!["d3", "d4"]);

        // Pass 2: same 5 replayed -> d3, d4 skipped; keeps d1, d2; drops d0.
        for i in 0..5 {
            pending.push(retained(&format!("d{i}"), b"v1"));
        }
        assert_eq!(pending.take_dropped(), 1);
        while let Some(MqttTransportEvent::Message(m)) = pending.pop_front() {
            let key = pending.observe_key(&m);
            seen.push(m.topic);
            pending.record_processed(key);
        }
        assert_eq!(seen, vec!["d3", "d4", "d1", "d2"]);

        // Pass 3: d0 arrives plus an updated d4 (v2); unchanged d1..d3 are skipped, 0 drops.
        for i in 0..4 {
            pending.push(retained(&format!("d{i}"), b"v1"));
        }
        pending.push(retained("d4", b"v2"));
        assert_eq!(pending.take_dropped(), 0);
        assert_eq!(pending.pop_front(), Some(retained("d0", b"v1")));
        assert_eq!(pending.pop_front(), Some(retained("d4", b"v2")));

        // A live message is never skipped and invalidates the recorded retained digest.
        pending.push(msg("d1", b"v1"));
        assert_eq!(pending.pop_front(), Some(msg("d1", b"v1")));
        pending.push(retained("d1", b"v1"));
        assert_eq!(pending.pop_front(), Some(retained("d1", b"v1")));

        // Finishing recovery clears the digest table.
        pending.finish_recovery();
        assert!(!pending.recovering);
        assert!(pending.seen_retained.is_empty());
        pending.push(retained("d2", b"v1"));
        assert_eq!(pending.pop_front(), Some(retained("d2", b"v1")));
    }
}
