//! Pluggable MQTT transport abstraction with a real `rumqttc` client and a
//! deterministic in-memory mock broker for testing.
//!
//! # TLS
//!
//! [`RumqttcConfig::with_tls`] dials the broker over TLS with `rustls` and the `ring`
//! provider (never `aws-lc-rs`). Given the broker's CA certificate, only that CA is trusted;
//! without one, the computer's trusted certificates are. A TLS setup that cannot be built
//! never falls back to plain TCP: the transport reports itself disconnected with the reason.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::RwLock;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, Mutex, Notify};

/// MQTT Quality of Service level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum QoS {
    #[default]
    AtMostOnce,
    AtLeastOnce,
    ExactlyOnce,
}

impl QoS {
    pub fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::AtLeastOnce,
            2 => Self::ExactlyOnce,
            _ => Self::AtMostOnce,
        }
    }

    fn to_rumqttc(self) -> rumqttc::QoS {
        match self {
            Self::AtMostOnce => rumqttc::QoS::AtMostOnce,
            Self::AtLeastOnce => rumqttc::QoS::AtLeastOnce,
            Self::ExactlyOnce => rumqttc::QoS::ExactlyOnce,
        }
    }

    fn from_rumqttc(qos: rumqttc::QoS) -> Self {
        match qos {
            rumqttc::QoS::AtMostOnce => Self::AtMostOnce,
            rumqttc::QoS::AtLeastOnce => Self::AtLeastOnce,
            rumqttc::QoS::ExactlyOnce => Self::ExactlyOnce,
        }
    }
}

/// An inbound or outbound MQTT publish packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttMessage {
    pub topic: String,
    pub payload: Vec<u8>,
    pub qos: QoS,
    pub retain: bool,
}

impl MqttMessage {
    pub fn new(topic: impl Into<String>, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            topic: topic.into(),
            payload: payload.into(),
            qos: QoS::AtLeastOnce,
            retain: false,
        }
    }

    pub fn with_qos(mut self, qos: QoS) -> Self {
        self.qos = qos;
        self
    }

    pub fn with_retain(mut self, retain: bool) -> Self {
        self.retain = retain;
        self
    }

    pub fn payload_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.payload)
    }
}

/// Lifecycle and message events produced by an [`MqttTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttTransportEvent {
    Connected,
    Disconnected { reason: String },
    Message(MqttMessage),
}

/// Errors returned by [`MqttTransport`] operations.
#[derive(Debug, Error)]
pub enum MqttTransportError {
    #[error("mqtt subscribe failed for '{topic}': {reason}")]
    Subscribe { topic: String, reason: String },
    #[error("mqtt unsubscribe failed for '{topic}': {reason}")]
    Unsubscribe { topic: String, reason: String },
    #[error("mqtt publish failed for '{topic}': {reason}")]
    Publish { topic: String, reason: String },
    #[error("mqtt transport disconnected")]
    Disconnected,
    #[error("MQTT TLS setup failed: {0}")]
    Tls(String),
}

/// Pluggable async MQTT client transport trait.
#[async_trait]
pub trait MqttTransport: Send + Sync + 'static {
    async fn subscribe(&self, topic_filter: &str, qos: QoS) -> Result<(), MqttTransportError>;
    async fn unsubscribe(&self, topic_filter: &str) -> Result<(), MqttTransportError>;
    async fn publish(&self, message: MqttMessage) -> Result<(), MqttTransportError>;
    async fn next_event(&self) -> Option<MqttTransportEvent>;
}

/// Clean-room OASIS MQTT 5.0 (§4.7) topic filter matcher supporting `+` and `#`.
pub fn mqtt_topic_matches(filter: &str, topic: &str) -> bool {
    if filter.is_empty() || topic.is_empty() {
        return false;
    }
    // OASIS MQTT §4.7.2: leading wildcard must not match $-prefixed server topics.
    if topic.starts_with('$') && (filter.starts_with('#') || filter.starts_with('+')) {
        return false;
    }

    let filter_levels: Vec<&str> = filter.split('/').collect();
    let topic_levels: Vec<&str> = topic.split('/').collect();

    let mut fi = 0usize;
    let mut ti = 0usize;

    while fi < filter_levels.len() {
        let f = filter_levels[fi];
        if f == "#" {
            // `#` is only valid as the final level and matches zero or more levels.
            return fi + 1 == filter_levels.len();
        }
        if ti >= topic_levels.len() {
            return false;
        }
        if f != "+" && f != topic_levels[ti] {
            return false;
        }
        fi += 1;
        ti += 1;
    }

    if ti == topic_levels.len() {
        return true;
    }
    // Check if the remaining filter level is a trailing `/#` matching parent level (`a/b/#` matches `a/b`).
    false
}

/// Extended check handling the MQTT §4.7.1.2 parent-level match for trailing `/#`
/// (e.g. `sport/tennis/player1/#` matches `sport/tennis/player1`).
pub fn mqtt_topic_matches_spec(filter: &str, topic: &str) -> bool {
    if mqtt_topic_matches(filter, topic) {
        return true;
    }
    if let Some(prefix) = filter.strip_suffix("/#") {
        if topic.starts_with('$') && (prefix.starts_with('+') || prefix.is_empty()) {
            return false;
        }
        return mqtt_topic_matches(prefix, topic);
    }
    false
}

/// Default maximum incoming and outgoing MQTT packet size (1 MiB).
const DEFAULT_MAX_PACKET_BYTES: usize = 1024 * 1024;
/// Floor for `RumqttcConfig::max_packet_bytes` (10 KiB, matching `rumqttc`'s default).
const MIN_MAX_PACKET_BYTES: usize = 10 * 1024;
/// Default deadline for a `SUBSCRIBE` request to receive its `SUBACK`.
const DEFAULT_SUBACK_TIMEOUT: Duration = Duration::from_secs(15);
/// Floor for `RumqttcConfig::suback_timeout` so a zero duration cannot spin.
const MIN_SUBACK_TIMEOUT: Duration = Duration::from_millis(10);
const SUBACK_TIMEOUT_REASON: &str = "timed out waiting for SUBACK";
const SUBACK_PKID_REUSED_REASON: &str = "MQTT packet identifier reused before SUBACK";

/// Configuration for the real `rumqttc` MQTT client transport.
#[derive(Clone)]
pub struct RumqttcConfig {
    pub client_id: String,
    pub host: String,
    pub port: u16,
    pub keep_alive_secs: u64,
    pub clean_session: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub channel_capacity: usize,
    /// Maximum incoming and outgoing MQTT packet size in bytes (default 1 MiB, clamped to at
    /// least 10 KiB) so large retained messages such as Zigbee2MQTT `bridge/devices` do not fail
    /// `eventloop.poll()` and trigger a reconnect loop.
    pub max_packet_bytes: usize,
    /// Maximum time `subscribe` waits to enqueue a `SUBSCRIBE` and receive its `SUBACK`
    /// (default 15 s, clamped to at least 10 ms).
    pub suback_timeout: Duration,
    /// Dial the broker over TLS (usually port 8883).
    pub tls: bool,
    /// The broker's CA certificate (PEM). With TLS on, only this CA is trusted; without it,
    /// the computer's trusted certificates are.
    pub ca_pem: Option<String>,
}

impl std::fmt::Debug for RumqttcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the password: configs end up in logs.
        f.debug_struct("RumqttcConfig")
            .field("client_id", &self.client_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("keep_alive_secs", &self.keep_alive_secs)
            .field("clean_session", &self.clean_session)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("channel_capacity", &self.channel_capacity)
            .field("max_packet_bytes", &self.max_packet_bytes)
            .field("suback_timeout", &self.suback_timeout)
            .field("tls", &self.tls)
            .field("ca_pem_set", &self.ca_pem.is_some())
            .finish()
    }
}

impl RumqttcConfig {
    pub fn new(client_id: impl Into<String>, host: impl Into<String>, port: u16) -> Self {
        Self {
            client_id: client_id.into(),
            host: host.into(),
            port,
            keep_alive_secs: 30,
            clean_session: true,
            username: None,
            password: None,
            channel_capacity: 256,
            max_packet_bytes: DEFAULT_MAX_PACKET_BYTES,
            suback_timeout: DEFAULT_SUBACK_TIMEOUT,
            tls: false,
            ca_pem: None,
        }
    }

    /// Dials the broker over TLS, trusting only `ca_pem` when given.
    pub fn with_tls(mut self, ca_pem: Option<String>) -> Self {
        self.tls = true;
        self.ca_pem = ca_pem;
        self
    }

    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }
}

type RustlsClientConfig = rumqttc::tokio_rustls::rustls::ClientConfig;

/// Builds the TLS client configuration for an MQTT broker, on `rustls` with the `ring`
/// provider.
///
/// With `ca_pem`, only the certificates in it are trusted (a broker with its own CA, as most
/// home brokers have). Without it, the computer's trusted certificates are.
pub fn tls_client_config(
    ca_pem: Option<&str>,
) -> Result<Arc<RustlsClientConfig>, MqttTransportError> {
    use rumqttc::tokio_rustls::rustls;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    let Some(pem) = ca_pem else {
        return platform_tls_config();
    };
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| MqttTransportError::Tls(format!("the CA certificate could not be read: {e}")))?;
    if certs.is_empty() {
        return Err(MqttTransportError::Tls(
            "the CA certificate PEM holds no certificate".to_string(),
        ));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| MqttTransportError::Tls(format!("the CA certificate is not usable: {e}")))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| MqttTransportError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// The computer's trusted certificates, as `rumqttc` loads them. Its loader panics on a
/// platform store it cannot read; that is reported as an error instead.
fn platform_tls_config() -> Result<Arc<RustlsClientConfig>, MqttTransportError> {
    match std::panic::catch_unwind(rumqttc::TlsConfiguration::default) {
        Ok(rumqttc::TlsConfiguration::Rustls(config)) => Ok(config),
        Ok(_) => Err(MqttTransportError::Tls(
            "the computer's trusted certificates are not available".to_string(),
        )),
        Err(_) => Err(MqttTransportError::Tls(
            "the computer's trusted certificates could not be loaded; give the broker's CA certificate"
                .to_string(),
        )),
    }
}

fn build_mqtt_options(config: RumqttcConfig) -> rumqttc::MqttOptions {
    let mut opts = rumqttc::MqttOptions::new(config.client_id, config.host, config.port);
    opts.set_keep_alive(Duration::from_secs(config.keep_alive_secs.max(5)));
    opts.set_clean_session(config.clean_session);
    let max_packet = config.max_packet_bytes.max(MIN_MAX_PACKET_BYTES);
    opts.set_max_packet_size(max_packet, max_packet);
    if let (Some(user), Some(pass)) = (config.username, config.password) {
        opts.set_credentials(user, pass);
    }
    opts
}

struct PendingSub {
    reply: oneshot::Sender<Result<(), String>>,
    deadline: tokio::time::Instant,
}

impl PendingSub {
    fn is_expired(&self, now: tokio::time::Instant) -> bool {
        self.reply.is_closed() || self.deadline <= now
    }
}

struct SubscribeRequest {
    topic: String,
    qos: rumqttc::QoS,
    pending: PendingSub,
}

fn suback_result(codes: &[rumqttc::SubscribeReasonCode]) -> Result<(), String> {
    if codes.is_empty() {
        return Err("broker returned an empty SUBACK".to_string());
    }
    if codes
        .iter()
        .any(|code| matches!(code, rumqttc::SubscribeReasonCode::Failure))
    {
        return Err("broker rejected subscription (SUBACK failure)".to_string());
    }
    Ok(())
}

fn next_sub_deadline(
    waiting: &Option<SubscribeRequest>,
    queued: &VecDeque<Option<PendingSub>>,
    inflight: &BTreeMap<u16, PendingSub>,
) -> Option<tokio::time::Instant> {
    waiting
        .iter()
        .map(|req| req.pending.deadline)
        .chain(queued.iter().flatten().map(|sub| sub.deadline))
        .chain(inflight.values().map(|sub| sub.deadline))
        .min()
}

fn mark_stale_sub(stale: &mut BTreeMap<u16, usize>, pkid: u16) {
    let count = stale.entry(pkid).or_insert(0);
    *count = count.saturating_add(1);
}

/// Removes expired or cancelled `SUBSCRIBE` waiters and notifies callers that timed out.
///
/// Entries in `queued` have already been handed to `rumqttc`, so they are replaced with `None`
/// tombstones rather than removed: `Outgoing::Subscribe(pkid)` must still pop 1:1 in FIFO order
/// so later callers are never paired with an expired packet identifier. Expired `inflight` packet
/// identifiers are quarantined in `stale` until their late `SUBACK` arrives or the connection
/// resets, because `rumqttc` wraps packet identifiers after `inflight` (default 100).
fn expire_pending_subs(
    now: tokio::time::Instant,
    waiting: &mut Option<SubscribeRequest>,
    queued: &mut VecDeque<Option<PendingSub>>,
    inflight: &mut BTreeMap<u16, PendingSub>,
    stale: &mut BTreeMap<u16, usize>,
) {
    if waiting.as_ref().is_some_and(|req| req.pending.is_expired(now)) {
        if let Some(req) = waiting.take() {
            let _ = req.pending.reply.send(Err(SUBACK_TIMEOUT_REASON.to_string()));
        }
    }
    for slot in queued.iter_mut() {
        if slot.as_ref().is_some_and(|sub| sub.is_expired(now)) {
            if let Some(sub) = slot.take() {
                let _ = sub.reply.send(Err(SUBACK_TIMEOUT_REASON.to_string()));
            }
        }
    }
    let expired: Vec<u16> = inflight
        .iter()
        .filter(|(_, sub)| sub.is_expired(now))
        .map(|(&pkid, _)| pkid)
        .collect();
    for pkid in expired {
        if let Some(sub) = inflight.remove(&pkid) {
            let _ = sub.reply.send(Err(SUBACK_TIMEOUT_REASON.to_string()));
            mark_stale_sub(stale, pkid);
        }
    }
}

/// Pairs an emitted `Outgoing::Subscribe(pkid)` with the oldest queued waiter.
///
/// If `pkid` still has an unacknowledged earlier `SUBSCRIBE` on this connection (live or
/// quarantined in `stale`), the replacement is rejected rather than paired with `pkid` so a late
/// `SUBACK` cannot resolve the wrong caller. Every `SUBSCRIBE` sent without a live waiter
/// increments `stale[pkid]` until its `SUBACK` is drained.
fn record_outgoing_sub(
    pkid: u16,
    now: tokio::time::Instant,
    queued: &mut VecDeque<Option<PendingSub>>,
    inflight: &mut BTreeMap<u16, PendingSub>,
    stale: &mut BTreeMap<u16, usize>,
) {
    let Some(slot) = queued.pop_front() else {
        return;
    };
    if let Some(prev) = inflight.remove(&pkid) {
        let _ = prev.reply.send(Err(SUBACK_PKID_REUSED_REASON.to_string()));
        mark_stale_sub(stale, pkid);
    }
    let ambiguous = stale.contains_key(&pkid);
    match slot {
        Some(sub) if sub.is_expired(now) => {
            let _ = sub.reply.send(Err(SUBACK_TIMEOUT_REASON.to_string()));
            mark_stale_sub(stale, pkid);
        }
        Some(sub) if ambiguous => {
            let _ = sub.reply.send(Err(SUBACK_PKID_REUSED_REASON.to_string()));
            mark_stale_sub(stale, pkid);
        }
        Some(sub) => {
            inflight.insert(pkid, sub);
        }
        None => {
            mark_stale_sub(stale, pkid);
        }
    }
}

fn record_incoming_suback(
    pkid: u16,
    return_codes: &[rumqttc::SubscribeReasonCode],
    inflight: &mut BTreeMap<u16, PendingSub>,
    stale: &mut BTreeMap<u16, usize>,
) {
    if let Some(sub) = inflight.remove(&pkid) {
        let _ = sub.reply.send(suback_result(return_codes));
    } else if let Some(count) = stale.get_mut(&pkid) {
        if *count <= 1 {
            stale.remove(&pkid);
        } else {
            *count -= 1;
        }
    }
}

fn try_submit_sub(
    client: &rumqttc::AsyncClient,
    req: SubscribeRequest,
    waiting: &mut Option<SubscribeRequest>,
    queued: &mut VecDeque<Option<PendingSub>>,
) {
    if req.pending.is_expired(tokio::time::Instant::now()) {
        let _ = req.pending.reply.send(Err(SUBACK_TIMEOUT_REASON.to_string()));
        return;
    }
    match client.try_subscribe(&req.topic, req.qos) {
        Ok(()) => queued.push_back(Some(req.pending)),
        Err(_) => *waiting = Some(req),
    }
}

fn fail_pending_subs(
    waiting: &mut Option<SubscribeRequest>,
    queued: &mut VecDeque<Option<PendingSub>>,
    inflight: &mut BTreeMap<u16, PendingSub>,
    stale: &mut BTreeMap<u16, usize>,
    sub_rx: &mut mpsc::Receiver<SubscribeRequest>,
    reason: &str,
) {
    if let Some(req) = waiting.take() {
        let _ = req.pending.reply.send(Err(reason.to_string()));
    }
    while let Some(slot) = queued.pop_front() {
        if let Some(sub) = slot {
            let _ = sub.reply.send(Err(reason.to_string()));
        }
    }
    for (_, sub) in std::mem::take(inflight) {
        let _ = sub.reply.send(Err(reason.to_string()));
    }
    stale.clear();
    while let Ok(req) = sub_rx.try_recv() {
        let _ = req.pending.reply.send(Err(reason.to_string()));
    }
}

/// Production MQTT client transport backed by `rumqttc::AsyncClient`.
pub struct RumqttcTransport {
    client: rumqttc::AsyncClient,
    sub_tx: mpsc::Sender<SubscribeRequest>,
    suback_timeout: Duration,
    events_rx: Mutex<mpsc::Receiver<MqttTransportEvent>>,
    eventloop_task: tokio::task::JoinHandle<()>,
}

impl RumqttcTransport {
    /// Creates a `RumqttcTransport` and starts its background network event loop.
    ///
    /// With TLS on and a TLS setup that cannot be built, nothing is dialled (never plain TCP):
    /// the transport reports itself disconnected with the reason, and every subscribe and
    /// publish fails.
    pub fn connect(config: RumqttcConfig) -> Self {
        let tls = config
            .tls
            .then(|| tls_client_config(config.ca_pem.as_deref()));
        let cap = config.channel_capacity.max(16);
        let suback_timeout = config.suback_timeout.max(MIN_SUBACK_TIMEOUT);
        let mut opts = build_mqtt_options(config);
        let tls_failure = match tls {
            Some(Ok(tls_config)) => {
                opts.set_transport(rumqttc::Transport::Tls(
                    rumqttc::TlsConfiguration::Rustls(tls_config),
                ));
                None
            }
            Some(Err(err)) => Some(err.to_string()),
            None => None,
        };

        // Both queues are bounded by `cap` for backpressure. Because `eventloop.poll()` pauses
        // while `tx.send()` waits on a full inbound queue, callers awaiting outbound requests
        // (`subscribe`/`unsubscribe`/`publish`) must keep draining `next_event()` (as
        // `MqttAdapter` does) so the two queues cannot deadlock.
        let (client, mut eventloop) = rumqttc::AsyncClient::new(opts, cap);
        let (tx, rx) = mpsc::channel(cap);
        let (sub_tx, mut sub_rx) = mpsc::channel::<SubscribeRequest>(cap);

        if let Some(reason) = tls_failure {
            // Dropping the event loop and subscribe receiver makes every request fail at once.
            drop(eventloop);
            drop(sub_rx);
            let _ = tx.try_send(MqttTransportEvent::Disconnected { reason });
            let eventloop_task = tokio::spawn(async move {
                // Keep the event stream open so the adapter keeps reporting why.
                let _keep_open = tx;
                std::future::pending::<()>().await;
            });
            return Self {
                client,
                sub_tx,
                suback_timeout,
                events_rx: Mutex::new(rx),
                eventloop_task,
            };
        }

        // `eventloop_task` exclusively submits `SUBSCRIBE` requests while connected so each
        // `Outgoing::Subscribe(pkid)` pairs 1:1 in FIFO order with its caller's `SUBACK` waiter.
        let loop_client = client.clone();
        let max_inflight_subs = usize::from(eventloop.mqtt_options.inflight()).max(1);
        let eventloop_task = tokio::spawn(async move {
            let mut connected = false;
            let mut sub_closed = false;
            let mut waiting_sub: Option<SubscribeRequest> = None;
            let mut queued_subs: VecDeque<Option<PendingSub>> = VecDeque::new();
            let mut inflight_subs: BTreeMap<u16, PendingSub> = BTreeMap::new();
            let mut stale_subs: BTreeMap<u16, usize> = BTreeMap::new();

            loop {
                expire_pending_subs(
                    tokio::time::Instant::now(),
                    &mut waiting_sub,
                    &mut queued_subs,
                    &mut inflight_subs,
                    &mut stale_subs,
                );
                if connected && queued_subs.len() + inflight_subs.len() < max_inflight_subs {
                    if let Some(req) = waiting_sub.take() {
                        try_submit_sub(&loop_client, req, &mut waiting_sub, &mut queued_subs);
                    }
                }

                // Pin `eventloop.poll()` so accepting or expiring a subscribe request never cancels
                // an in-progress network write or flush.
                let polled = {
                    let poll = eventloop.poll();
                    tokio::pin!(poll);
                    loop {
                        let can_accept_sub = connected
                            && !sub_closed
                            && waiting_sub.is_none()
                            && queued_subs.len() + inflight_subs.len() < max_inflight_subs;
                        let next_deadline =
                            next_sub_deadline(&waiting_sub, &queued_subs, &inflight_subs);
                        tokio::select! {
                            res = &mut poll => break res,
                            _ = async {
                                if let Some(at) = next_deadline {
                                    tokio::time::sleep_until(at).await;
                                }
                            }, if next_deadline.is_some() => {
                                let now = next_deadline.map_or_else(
                                    tokio::time::Instant::now,
                                    |at| tokio::time::Instant::now().max(at),
                                );
                                expire_pending_subs(
                                    now,
                                    &mut waiting_sub,
                                    &mut queued_subs,
                                    &mut inflight_subs,
                                    &mut stale_subs,
                                );
                                if connected
                                    && queued_subs.len() + inflight_subs.len() < max_inflight_subs
                                {
                                    if let Some(req) = waiting_sub.take() {
                                        try_submit_sub(
                                            &loop_client,
                                            req,
                                            &mut waiting_sub,
                                            &mut queued_subs,
                                        );
                                    }
                                }
                            }
                            maybe_req = sub_rx.recv(), if can_accept_sub => {
                                match maybe_req {
                                    Some(req) => try_submit_sub(
                                        &loop_client,
                                        req,
                                        &mut waiting_sub,
                                        &mut queued_subs,
                                    ),
                                    None => sub_closed = true,
                                }
                            }
                        }
                    }
                };

                match polled {
                    Ok(rumqttc::Event::Incoming(rumqttc::Packet::ConnAck(_))) => {
                        connected = true;
                        stale_subs.clear();
                        if tx.send(MqttTransportEvent::Connected).await.is_err() {
                            break;
                        }
                    }
                    Ok(rumqttc::Event::Outgoing(rumqttc::Outgoing::Subscribe(pkid))) => {
                        record_outgoing_sub(
                            pkid,
                            tokio::time::Instant::now(),
                            &mut queued_subs,
                            &mut inflight_subs,
                            &mut stale_subs,
                        );
                    }
                    Ok(rumqttc::Event::Incoming(rumqttc::Packet::SubAck(suback))) => {
                        record_incoming_suback(
                            suback.pkid,
                            &suback.return_codes,
                            &mut inflight_subs,
                            &mut stale_subs,
                        );
                    }
                    Ok(rumqttc::Event::Incoming(rumqttc::Packet::Publish(p))) => {
                        let msg = MqttMessage {
                            topic: p.topic,
                            payload: p.payload.to_vec(),
                            qos: QoS::from_rumqttc(p.qos),
                            retain: p.retain,
                        };
                        if tx.send(MqttTransportEvent::Message(msg)).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        connected = false;
                        let reason = err.to_string();
                        // Drop unsent SUBSCRIBEs moved into `pending` by `eventloop.clean()` and
                        // any buffered subscribe/SUBACK events left after a failed flush so a
                        // later session cannot pair stale packets with new waiters.
                        eventloop
                            .pending
                            .retain(|req| !matches!(req, rumqttc::Request::Subscribe(_)));
                        eventloop.state.events.retain(|ev| {
                            !matches!(
                                ev,
                                rumqttc::Event::Outgoing(rumqttc::Outgoing::Subscribe(_))
                                    | rumqttc::Event::Incoming(rumqttc::Packet::SubAck(_))
                            )
                        });
                        fail_pending_subs(
                            &mut waiting_sub,
                            &mut queued_subs,
                            &mut inflight_subs,
                            &mut stale_subs,
                            &mut sub_rx,
                            &reason,
                        );
                        if tx
                            .send(MqttTransportEvent::Disconnected { reason })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        });

        Self {
            client,
            sub_tx,
            suback_timeout,
            events_rx: Mutex::new(rx),
            eventloop_task,
        }
    }
}

impl Drop for RumqttcTransport {
    fn drop(&mut self) {
        self.eventloop_task.abort();
    }
}

#[async_trait]
impl MqttTransport for RumqttcTransport {
    async fn subscribe(&self, topic_filter: &str, qos: QoS) -> Result<(), MqttTransportError> {
        if !rumqttc::valid_filter(topic_filter) {
            return Err(MqttTransportError::Subscribe {
                topic: topic_filter.to_string(),
                reason: "invalid MQTT topic filter".to_string(),
            });
        }
        let deadline = tokio::time::Instant::now() + self.suback_timeout;
        let (reply_tx, reply_rx) = oneshot::channel();
        let req = SubscribeRequest {
            topic: topic_filter.to_string(),
            qos: qos.to_rumqttc(),
            pending: PendingSub {
                reply: reply_tx,
                deadline,
            },
        };
        let timeout_err = || MqttTransportError::Subscribe {
            topic: topic_filter.to_string(),
            reason: SUBACK_TIMEOUT_REASON.to_string(),
        };
        match tokio::time::timeout_at(deadline, self.sub_tx.send(req)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(MqttTransportError::Disconnected),
            Err(_) => return Err(timeout_err()),
        }
        match tokio::time::timeout_at(deadline, reply_rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(reason))) => Err(MqttTransportError::Subscribe {
                topic: topic_filter.to_string(),
                reason,
            }),
            Ok(Err(_)) => Err(MqttTransportError::Disconnected),
            Err(_) => Err(timeout_err()),
        }
    }

    async fn unsubscribe(&self, topic_filter: &str) -> Result<(), MqttTransportError> {
        self.client
            .unsubscribe(topic_filter)
            .await
            .map_err(|e| MqttTransportError::Unsubscribe {
                topic: topic_filter.to_string(),
                reason: e.to_string(),
            })
    }

    async fn publish(&self, message: MqttMessage) -> Result<(), MqttTransportError> {
        self.client
            .publish(
                &message.topic,
                message.qos.to_rumqttc(),
                message.retain,
                message.payload,
            )
            .await
            .map_err(|e| MqttTransportError::Publish {
                topic: message.topic,
                reason: e.to_string(),
            })
    }

    async fn next_event(&self) -> Option<MqttTransportEvent> {
        self.events_rx.lock().await.recv().await
    }
}

struct MockClientSlot {
    subscriptions: HashSet<String>,
    tx: mpsc::UnboundedSender<MqttTransportEvent>,
}

#[derive(Default)]
struct MockBrokerState {
    next_client_id: u64,
    clients: BTreeMap<u64, MockClientSlot>,
    retained: BTreeMap<String, MqttMessage>,
    published: Vec<MqttMessage>,
}

/// Deterministic in-memory MQTT broker for unit and integration tests.
///
/// Supports wildcard subscriptions (`+`, `#`), retained message storage and replay
/// on subscribe, and multi-client pub/sub inspection without network sockets.
#[derive(Clone, Default)]
pub struct MockMqttBroker {
    state: Arc<RwLock<MockBrokerState>>,
    publish_notify: Arc<Notify>,
}

impl MockMqttBroker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Connects a new [`MockMqttTransport`] client to this in-memory broker.
    pub fn connect_client(&self) -> Arc<MockMqttTransport> {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = tx.send(MqttTransportEvent::Connected);
        let client_id = {
            let mut guard = self.state.write();
            guard.next_client_id += 1;
            let id = guard.next_client_id;
            guard.clients.insert(
                id,
                MockClientSlot {
                    subscriptions: HashSet::new(),
                    tx,
                },
            );
            id
        };
        Arc::new(MockMqttTransport {
            client_id,
            broker: self.clone(),
            rx: Mutex::new(rx),
        })
    }

    /// Publishes a message from an external simulated device into the broker.
    pub fn publish_from_device(&self, msg: MqttMessage) {
        self.route_publish(msg, None);
    }

    /// Convenience helper for publishing a UTF-8 string payload from a simulated device.
    pub fn publish_str(&self, topic: impl Into<String>, payload: impl AsRef<str>, retain: bool) {
        self.publish_from_device(
            MqttMessage::new(topic, payload.as_ref().as_bytes().to_vec()).with_retain(retain),
        );
    }

    /// Returns all messages published through this broker (both device and adapter).
    pub fn all_published(&self) -> Vec<MqttMessage> {
        self.state.read().published.clone()
    }

    /// Returns all messages published on an exact `topic`.
    pub fn published_on(&self, topic: &str) -> Vec<MqttMessage> {
        self.state
            .read()
            .published
            .iter()
            .filter(|m| m.topic == topic)
            .cloned()
            .collect()
    }

    /// Returns the currently retained message for `topic`, if any.
    pub fn retained(&self, topic: &str) -> Option<MqttMessage> {
        self.state.read().retained.get(topic).cloned()
    }

    /// Returns the active subscription filters for a connected client.
    pub fn subscriptions_for(&self, client_id: u64) -> HashSet<String> {
        self.state
            .read()
            .clients
            .get(&client_id)
            .map(|c| c.subscriptions.clone())
            .unwrap_or_default()
    }

    /// Simulates a clean-session broker disconnect + reconnect for `client_id`.
    ///
    /// Clears all broker-side subscriptions for `client_id` (matching MQTT clean-session
    /// reconnect semantics) and delivers `Disconnected` followed by `Connected`.
    pub fn simulate_reconnect(&self, client_id: u64) {
        let tx = {
            let mut guard = self.state.write();
            let Some(slot) = guard.clients.get_mut(&client_id) else {
                return;
            };
            slot.subscriptions.clear();
            slot.tx.clone()
        };
        let _ = tx.send(MqttTransportEvent::Disconnected {
            reason: "simulated broker reconnect".to_string(),
        });
        let _ = tx.send(MqttTransportEvent::Connected);
    }

    /// Waits until a message is published on `topic` (after `already_seen` prior messages on it).
    pub async fn wait_for_publish(
        &self,
        topic: &str,
        already_seen: usize,
        timeout: Duration,
    ) -> Option<MqttMessage> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.publish_notify.notified();
            {
                let guard = self.state.read();
                let matches: Vec<&MqttMessage> = guard
                    .published
                    .iter()
                    .filter(|m| m.topic == topic)
                    .collect();
                if matches.len() > already_seen {
                    return Some(matches[already_seen].clone());
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return None;
            }
        }
    }

    fn route_publish(&self, msg: MqttMessage, _source_client: Option<u64>) {
        let recipients: Vec<mpsc::UnboundedSender<MqttTransportEvent>> = {
            let mut guard = self.state.write();
            if msg.retain {
                if msg.payload.is_empty() {
                    guard.retained.remove(&msg.topic);
                } else {
                    guard.retained.insert(msg.topic.clone(), msg.clone());
                }
            }
            guard.published.push(msg.clone());
            guard
                .clients
                .values()
                .filter(|slot| {
                    slot.subscriptions
                        .iter()
                        .any(|filter| mqtt_topic_matches_spec(filter, &msg.topic))
                })
                .map(|slot| slot.tx.clone())
                .collect()
        };

        // Live deliveries carry retain=false unless replayed on subscribe (OASIS MQTT §3.3.1.3).
        let live_msg = MqttMessage {
            retain: false,
            ..msg
        };
        for tx in recipients {
            let _ = tx.send(MqttTransportEvent::Message(live_msg.clone()));
        }
        self.publish_notify.notify_waiters();
    }

    fn client_subscribe(&self, client_id: u64, filter: &str) -> Result<(), MqttTransportError> {
        let (tx, replayed) = {
            let mut guard = self.state.write();
            let replayed: Vec<MqttMessage> = guard
                .retained
                .values()
                .filter(|m| mqtt_topic_matches_spec(filter, &m.topic))
                .cloned()
                .collect();
            let slot = guard
                .clients
                .get_mut(&client_id)
                .ok_or(MqttTransportError::Disconnected)?;
            let newly_inserted = slot.subscriptions.insert(filter.to_string());
            let tx = slot.tx.clone();
            if newly_inserted {
                (tx, replayed)
            } else {
                (tx, Vec::new())
            }
        };
        for mut msg in replayed {
            msg.retain = true;
            let _ = tx.send(MqttTransportEvent::Message(msg));
        }
        Ok(())
    }

    fn client_unsubscribe(&self, client_id: u64, filter: &str) -> Result<(), MqttTransportError> {
        let mut guard = self.state.write();
        let slot = guard
            .clients
            .get_mut(&client_id)
            .ok_or(MqttTransportError::Disconnected)?;
        slot.subscriptions.remove(filter);
        Ok(())
    }
}

/// Client handle connected to a [`MockMqttBroker`].
pub struct MockMqttTransport {
    client_id: u64,
    broker: MockMqttBroker,
    rx: Mutex<mpsc::UnboundedReceiver<MqttTransportEvent>>,
}

impl MockMqttTransport {
    pub fn client_id(&self) -> u64 {
        self.client_id
    }
}

#[async_trait]
impl MqttTransport for MockMqttTransport {
    async fn subscribe(&self, topic_filter: &str, _qos: QoS) -> Result<(), MqttTransportError> {
        self.broker.client_subscribe(self.client_id, topic_filter)
    }

    async fn unsubscribe(&self, topic_filter: &str) -> Result<(), MqttTransportError> {
        self.broker.client_unsubscribe(self.client_id, topic_filter)
    }

    async fn publish(&self, message: MqttMessage) -> Result<(), MqttTransportError> {
        self.broker.route_publish(message, Some(self.client_id));
        Ok(())
    }

    async fn next_event(&self) -> Option<MqttTransportEvent> {
        self.rx.lock().await.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A self-signed P-256 CA certificate made only for these tests (its key was discarded).
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBejCCAR+gAwIBAgIJAI/MzE/guJhrMAoGCCqGSM49BAMCMB8xHTAbBgNVBAMM
FFdyYXRoIFRlc3QgQnJva2VyIENBMCAXDTI2MTIxNDEzMzYyMFoYDzIxMjYxMTIw
MTMzNjIwWjAfMR0wGwYDVQQDDBRXcmF0aCBUZXN0IEJyb2tlciBDQTBZMBMGByqG
SM49AgEGCCqGSM49AwEHA0IABDwnJ+6HB7gcSRtcDFD42zFjkecCdYTjpqvLRAK2
qJeSOru184NS5k+9YUSHFua5ID3XEbVHSGQ60mfdRadizsSjQjBAMA8GA1UdEwEB
/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMB0GA1UdDgQWBBRtp2JMlY0rHiArpKY8
iERGdvtw0zAKBggqhkjOPQQDAgNJADBGAiEAll4YxO1GFZ2eJxY2Ip4EenNJ3T5c
Jeboo5GGyqHwJYgCIQCh1wY3Wh42RbZmv2teUeErN7pVo4BX4Wo/MQCT0F+f/g==
-----END CERTIFICATE-----
";

    #[test]
    fn tls_trusts_a_given_ca_and_refuses_an_unreadable_one() {
        assert!(tls_client_config(Some(TEST_CA_PEM)).is_ok());
        let garbage = tls_client_config(Some("-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n"));
        assert!(matches!(garbage, Err(MqttTransportError::Tls(_))));
        let empty = tls_client_config(Some("no certificate here"));
        assert!(matches!(empty, Err(MqttTransportError::Tls(_))));
    }

    #[test]
    fn max_packet_bytes_defaults_to_one_mib_and_clamps_to_floor() {
        let default_cfg = RumqttcConfig::new("c", "broker", 1883);
        assert_eq!(default_cfg.max_packet_bytes, 1024 * 1024);
        assert_eq!(build_mqtt_options(default_cfg).max_packet_size(), 1024 * 1024);

        let mut tiny_cfg = RumqttcConfig::new("c", "broker", 1883);
        tiny_cfg.max_packet_bytes = 512;
        assert_eq!(build_mqtt_options(tiny_cfg).max_packet_size(), 10 * 1024);
    }

    #[test]
    fn tls_is_off_by_default_and_the_password_never_prints() {
        let plain = RumqttcConfig::new("c", "broker", 1883).with_credentials("u", "hunter2");
        assert!(!plain.tls);
        assert!(!format!("{plain:?}").contains("hunter2"));
        let secure = plain.with_tls(Some(TEST_CA_PEM.to_string()));
        assert!(secure.tls);
        assert!(secure.ca_pem.is_some());
    }

    #[tokio::test]
    async fn a_tls_setup_that_cannot_be_built_never_dials_and_says_why() {
        let config = RumqttcConfig::new("c", "192.0.2.1", 8883).with_tls(Some("bad".to_string()));
        let transport = RumqttcTransport::connect(config);
        let event = tokio::time::timeout(Duration::from_secs(2), transport.next_event())
            .await
            .expect("an event")
            .expect("the stream stays open");
        match event {
            MqttTransportEvent::Disconnected { reason } => {
                assert!(reason.contains("TLS"), "{reason}");
            }
            other => panic!("expected a disconnect, got {other:?}"),
        }
        assert!(transport.subscribe("a/b", QoS::AtLeastOnce).await.is_err());
    }

    #[test]
    fn wildcard_matching_follows_mqtt_spec() {
        assert!(mqtt_topic_matches_spec(
            "homeassistant/+/+/config",
            "homeassistant/light/lamp/config"
        ));
        assert!(!mqtt_topic_matches_spec(
            "homeassistant/+/+/config",
            "homeassistant/light/node1/lamp/config"
        ));
        assert!(mqtt_topic_matches_spec(
            "homeassistant/+/+/+/config",
            "homeassistant/light/node1/lamp/config"
        ));
        assert!(mqtt_topic_matches_spec("zigbee2mqtt/#", "zigbee2mqtt"));
        assert!(mqtt_topic_matches_spec(
            "zigbee2mqtt/#",
            "zigbee2mqtt/kitchen/bulb"
        ));
        assert!(!mqtt_topic_matches_spec("#", "$SYS/broker/uptime"));
        assert!(!mqtt_topic_matches_spec("+/broker/uptime", "$SYS/broker/uptime"));
        assert!(mqtt_topic_matches_spec(
            "$SYS/broker/+",
            "$SYS/broker/uptime"
        ));
    }

    async fn read_packet(stream: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
        use tokio::io::AsyncReadExt;
        let header = stream.read_u8().await.ok()?;
        let mut remaining = 0usize;
        let mut shift = 0u32;
        loop {
            let byte = stream.read_u8().await.ok()?;
            remaining |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 21 {
                return None;
            }
        }
        let mut body = vec![0u8; remaining];
        stream.read_exact(&mut body).await.ok()?;
        Some((header, body))
    }

    #[tokio::test]
    async fn rumqttc_subscribe_waits_for_suback_and_reports_rejection_and_disconnect() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (hdr, _) = read_packet(&mut stream).await.expect("CONNECT");
            assert_eq!(hdr & 0xf0, 0x10);
            stream.write_all(&[0x20, 0x02, 0x00, 0x00]).await.unwrap();

            // 1. Accept first SUBSCRIBE (QoS 1).
            let (hdr, body) = read_packet(&mut stream).await.expect("SUBSCRIBE 1");
            assert_eq!(hdr, 0x82);
            stream
                .write_all(&[0x90, 0x03, body[0], body[1], 0x01])
                .await
                .unwrap();

            // 2. Reject second SUBSCRIBE with SUBACK failure (0x80).
            let (hdr, body) = read_packet(&mut stream).await.expect("SUBSCRIBE 2");
            assert_eq!(hdr, 0x82);
            stream
                .write_all(&[0x90, 0x03, body[0], body[1], 0x80])
                .await
                .unwrap();

            // 3. Drop connection before answering third SUBSCRIBE.
            let (hdr, _) = read_packet(&mut stream).await.expect("SUBSCRIBE 3");
            assert_eq!(hdr, 0x82);
            drop(stream);
        });

        let transport =
            RumqttcTransport::connect(RumqttcConfig::new("suback-test", "127.0.0.1", addr.port()));
        let timeout = Duration::from_secs(2);

        let ev = tokio::time::timeout(timeout, transport.next_event())
            .await
            .expect("connected event")
            .expect("stream open");
        assert_eq!(ev, MqttTransportEvent::Connected);

        // Invalid filter fails immediately without touching the broker.
        assert!(matches!(
            transport.subscribe("a/#/b", QoS::AtLeastOnce).await,
            Err(MqttTransportError::Subscribe { .. })
        ));

        tokio::time::timeout(timeout, transport.subscribe("ok/topic", QoS::AtLeastOnce))
            .await
            .expect("accepted subscribe timed out")
            .expect("SUBACK 0x01 must succeed");

        let rejected =
            tokio::time::timeout(timeout, transport.subscribe("denied/topic", QoS::AtLeastOnce))
                .await
                .expect("rejected subscribe timed out");
        match rejected {
            Err(MqttTransportError::Subscribe { topic, reason }) => {
                assert_eq!(topic, "denied/topic");
                assert!(reason.contains("SUBACK"), "{reason}");
            }
            other => panic!("expected SUBACK failure error, got {other:?}"),
        }

        let dropped =
            tokio::time::timeout(timeout, transport.subscribe("drop/topic", QoS::AtLeastOnce))
                .await
                .expect("disconnected subscribe timed out");
        assert!(dropped.is_err(), "expected error on disconnect before SUBACK");

        server.await.unwrap();
    }

    #[test]
    fn expire_pending_subs_keeps_queued_fifo_tombstones_and_clears_inflight() {
        let past = tokio::time::Instant::now();
        let now = past + Duration::from_millis(1);
        let future = now + Duration::from_secs(5);

        let (wait_tx, mut wait_rx) = oneshot::channel();
        let mut waiting = Some(SubscribeRequest {
            topic: "w".to_string(),
            qos: rumqttc::QoS::AtLeastOnce,
            pending: PendingSub {
                reply: wait_tx,
                deadline: past,
            },
        });

        let (q_exp_tx, mut q_exp_rx) = oneshot::channel();
        let (q_live_tx, mut q_live_rx) = oneshot::channel();
        let mut queued = VecDeque::from([
            Some(PendingSub {
                reply: q_exp_tx,
                deadline: past,
            }),
            Some(PendingSub {
                reply: q_live_tx,
                deadline: future,
            }),
        ]);

        let (in_exp_tx, mut in_exp_rx) = oneshot::channel();
        let (in_closed_tx, in_closed_rx) = oneshot::channel();
        drop(in_closed_rx);
        let (in_live_tx, mut in_live_rx) = oneshot::channel();
        let mut inflight = BTreeMap::from([
            (
                1,
                PendingSub {
                    reply: in_exp_tx,
                    deadline: past,
                },
            ),
            (
                2,
                PendingSub {
                    reply: in_closed_tx,
                    deadline: future,
                },
            ),
            (
                3,
                PendingSub {
                    reply: in_live_tx,
                    deadline: future,
                },
            ),
        ]);

        let mut stale = BTreeMap::new();
        expire_pending_subs(now, &mut waiting, &mut queued, &mut inflight, &mut stale);

        assert!(waiting.is_none());
        assert_eq!(wait_rx.try_recv().unwrap(), Err(SUBACK_TIMEOUT_REASON.to_string()));
        // Tombstone keeps the live waiter aligned with the second Outgoing::Subscribe.
        assert_eq!(queued.len(), 2);
        assert!(queued[0].is_none());
        assert!(queued[1].is_some());
        assert_eq!(q_exp_rx.try_recv().unwrap(), Err(SUBACK_TIMEOUT_REASON.to_string()));
        assert!(q_live_rx.try_recv().is_err());

        assert_eq!(inflight.keys().copied().collect::<Vec<_>>(), vec![3]);
        assert_eq!(stale, BTreeMap::from([(1, 1), (2, 1)]));
        assert_eq!(in_exp_rx.try_recv().unwrap(), Err(SUBACK_TIMEOUT_REASON.to_string()));
        assert!(in_live_rx.try_recv().is_err());
        assert_eq!(next_sub_deadline(&waiting, &queued, &inflight), Some(future));
    }

    #[test]
    fn reused_expired_pkid_is_rejected_until_all_stale_subacks_arrive() {
        let past = tokio::time::Instant::now();
        let now = past + Duration::from_millis(1);
        let future = now + Duration::from_secs(5);
        let ok_code = [rumqttc::SubscribeReasonCode::Success(rumqttc::QoS::AtLeastOnce)];
        let err_code = [rumqttc::SubscribeReasonCode::Failure];

        let mut waiting = None;
        let mut queued = VecDeque::new();
        let (exp_tx, _exp_rx) = oneshot::channel();
        let mut inflight = BTreeMap::from([(1, PendingSub { reply: exp_tx, deadline: past })]);
        let mut stale = BTreeMap::new();

        expire_pending_subs(now, &mut waiting, &mut queued, &mut inflight, &mut stale);
        assert_eq!(stale, BTreeMap::from([(1, 1)]));

        // Wrapping onto quarantined pkid 1 rejects the replacement instead of pairing it with the
        // still-outstanding SUBACK for the expired request.
        let (rep_tx, mut rep_rx) = oneshot::channel();
        queued.push_back(Some(PendingSub { reply: rep_tx, deadline: future }));
        record_outgoing_sub(1, now, &mut queued, &mut inflight, &mut stale);
        assert!(inflight.is_empty());
        assert_eq!(stale.get(&1), Some(&2));
        assert_eq!(rep_rx.try_recv().unwrap(), Err(SUBACK_PKID_REUSED_REASON.to_string()));

        // A single late SUBACK leaves the second unacknowledged SUBSCRIBE quarantined.
        record_incoming_suback(1, &ok_code, &mut inflight, &mut stale);
        assert_eq!(stale.get(&1), Some(&1));

        // Once the remaining stale SUBACK arrives, pkid 1 is safe to reuse.
        record_incoming_suback(1, &err_code, &mut inflight, &mut stale);
        assert!(!stale.contains_key(&1));

        let (clean_tx, mut clean_rx) = oneshot::channel();
        queued.push_back(Some(PendingSub { reply: clean_tx, deadline: future }));
        record_outgoing_sub(1, now, &mut queued, &mut inflight, &mut stale);
        record_incoming_suback(1, &ok_code, &mut inflight, &mut stale);
        assert_eq!(clean_rx.try_recv().unwrap(), Ok(()));

        // Queued tombstones and live-waiter collisions also quarantine their pkid until cleared.
        queued.push_back(None);
        record_outgoing_sub(7, now, &mut queued, &mut inflight, &mut stale);
        assert_eq!(stale.get(&7), Some(&1));

        let (live_tx, mut live_rx) = oneshot::channel();
        let (dup_tx, mut dup_rx) = oneshot::channel();
        inflight.insert(8, PendingSub { reply: live_tx, deadline: future });
        queued.push_back(Some(PendingSub { reply: dup_tx, deadline: future }));
        record_outgoing_sub(8, now, &mut queued, &mut inflight, &mut stale);
        assert!(!inflight.contains_key(&8));
        assert_eq!(stale.get(&8), Some(&2));
        assert_eq!(live_rx.try_recv().unwrap(), Err(SUBACK_PKID_REUSED_REASON.to_string()));
        assert_eq!(dup_rx.try_recv().unwrap(), Err(SUBACK_PKID_REUSED_REASON.to_string()));

        let (_sub_tx, mut sub_rx) = mpsc::channel(1);
        fail_pending_subs(&mut waiting, &mut queued, &mut inflight, &mut stale, &mut sub_rx, "down");
        assert!(stale.is_empty());
    }

    #[tokio::test]
    async fn rumqttc_subscribe_times_out_when_broker_withholds_suback_and_cleans_up() {
        use tokio::io::AsyncWriteExt;

        // Matches rumqttc's default `inflight` limit (100): if timed-out waiters were not removed
        // from `inflight_subs`, the follow-up `ok/topic` subscribe could never be accepted.
        const STUCK_COUNT: usize = 100;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (hdr, _) = read_packet(&mut stream).await.expect("CONNECT");
            assert_eq!(hdr & 0xf0, 0x10);
            stream.write_all(&[0x20, 0x02, 0x00, 0x00]).await.unwrap();

            let mut stuck_pkids = Vec::new();
            let mut freed_pkid = None;
            let mut ping_count = 0usize;
            while let Some((hdr, body)) = read_packet(&mut stream).await {
                match hdr & 0xf0 {
                    0xc0 => {
                        // Stay responsive to keep-alive PINGREQ while withholding SUBACK.
                        ping_count += 1;
                        stream.write_all(&[0xd0, 0x00]).await.unwrap();
                    }
                    0x80 => {
                        let pkid = u16::from_be_bytes([body[0], body[1]]);
                        let len = u16::from_be_bytes([body[2], body[3]]) as usize;
                        let topic = std::str::from_utf8(&body[4..4 + len]).unwrap();
                        if topic.starts_with("stuck/") {
                            stuck_pkids.push(pkid);
                        } else if topic == "reused/topic" {
                            // rumqttc wrapped onto an expired, still-unacknowledged pkid. Emit a
                            // stale success SUBACK matching the replacement pkid (plus a failure
                            // SUBACK for the replacement itself); neither may resolve it as Ok.
                            assert!(
                                stuck_pkids.contains(&pkid),
                                "expected wrapped pkid {pkid} to match an expired request"
                            );
                            stream
                                .write_all(&[0x90, 0x03, body[0], body[1], 0x01])
                                .await
                                .unwrap();
                            stream
                                .write_all(&[0x90, 0x03, body[0], body[1], 0x80])
                                .await
                                .unwrap();
                            // Drain the late SUBACK for the next pkid, then send a QoS 0 barrier so
                            // the client knows the quarantine cleared before issuing `ok/topic`.
                            let next_pkid = (pkid % STUCK_COUNT as u16) + 1;
                            freed_pkid = Some(next_pkid);
                            let [hi, lo] = next_pkid.to_be_bytes();
                            stream
                                .write_all(&[0x90, 0x03, hi, lo, 0x80])
                                .await
                                .unwrap();
                            let mut sync = vec![0x30, 0x11, 0x00, 0x0a];
                            sync.extend_from_slice(b"sync/topic");
                            sync.extend_from_slice(b"ready");
                            stream.write_all(&sync).await.unwrap();
                        } else if topic == "ok/topic" {
                            assert_eq!(Some(pkid), freed_pkid);
                            stream
                                .write_all(&[0x90, 0x03, body[0], body[1], 0x01])
                                .await
                                .unwrap();
                            let mut publish = vec![0x30, 0x0f, 0x00, 0x08];
                            publish.extend_from_slice(b"ok/topic");
                            publish.extend_from_slice(b"alive");
                            stream.write_all(&publish).await.unwrap();
                            let _ = done_rx.await;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            (stuck_pkids.len(), ping_count)
        });

        let mut cfg = RumqttcConfig::new("suback-timeout-test", "127.0.0.1", addr.port());
        cfg.keep_alive_secs = 5;
        cfg.suback_timeout = Duration::from_millis(6_500);
        cfg.channel_capacity = 256;
        let transport = Arc::new(RumqttcTransport::connect(cfg));

        let ev = tokio::time::timeout(Duration::from_secs(3), transport.next_event())
            .await
            .expect("connected event")
            .expect("stream open");
        assert_eq!(ev, MqttTransportEvent::Connected);

        let handles: Vec<_> = (0..STUCK_COUNT)
            .map(|i| {
                let t = Arc::clone(&transport);
                tokio::spawn(async move {
                    let topic = format!("stuck/{i}");
                    let res = t.subscribe(&topic, QoS::AtLeastOnce).await;
                    (topic, res)
                })
            })
            .collect();

        for handle in handles {
            let (expected_topic, res) = tokio::time::timeout(Duration::from_secs(12), handle)
                .await
                .expect("subscribe exceeded outer deadline")
                .unwrap();
            match res {
                Err(MqttTransportError::Subscribe { topic, reason }) => {
                    assert_eq!(topic, expected_topic);
                    assert_eq!(reason, SUBACK_TIMEOUT_REASON);
                }
                other => panic!("expected SUBACK timeout for {expected_topic}, got {other:?}"),
            }
        }

        let reused = tokio::time::timeout(
            Duration::from_secs(3),
            transport.subscribe("reused/topic", QoS::AtLeastOnce),
        )
        .await
        .expect("replacement subscribe stalled; expired waiters were not cleaned up");
        match reused {
            Err(MqttTransportError::Subscribe { topic, reason }) => {
                assert_eq!(topic, "reused/topic");
                assert_eq!(reason, SUBACK_PKID_REUSED_REASON);
            }
            other => panic!("expected reused-pkid error despite stale SUBACK, got {other:?}"),
        }

        let sync = tokio::time::timeout(Duration::from_secs(3), transport.next_event())
            .await
            .expect("sync publish event")
            .expect("stream open");
        match sync {
            MqttTransportEvent::Message(msg) => {
                assert_eq!(msg.topic, "sync/topic");
                assert_eq!(msg.payload, b"ready");
            }
            other => panic!("expected sync message without disconnect, got {other:?}"),
        }

        tokio::time::timeout(
            Duration::from_secs(3),
            transport.subscribe("ok/topic", QoS::AtLeastOnce),
        )
        .await
        .expect("follow-up subscribe stalled after stale SUBACK drained")
        .expect("follow-up subscribe must succeed once its pkid's stale SUBACK drained");

        let next = tokio::time::timeout(Duration::from_secs(3), transport.next_event())
            .await
            .expect("publish event")
            .expect("stream open");
        match next {
            MqttTransportEvent::Message(msg) => {
                assert_eq!(msg.topic, "ok/topic");
                assert_eq!(msg.payload, b"alive");
            }
            other => panic!("expected live message without disconnect, got {other:?}"),
        }

        let _ = done_tx.send(());
        let (stuck_seen, ping_count) = tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("server shutdown")
            .unwrap();
        assert_eq!(stuck_seen, STUCK_COUNT);
        assert!(ping_count >= 1, "expected broker to answer at least one PINGREQ");
    }
}
