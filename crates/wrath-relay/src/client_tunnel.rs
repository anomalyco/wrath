//! Remote client side of the end-to-end encrypted relay tunnel.
//!
//! This module dials *in* to a [`crate::relay_server`] from anywhere, presents a hub-issued
//! admission ticket, authenticates the home hub against a **pinned** Noise static key and then
//! exposes the resulting encrypted session two ways:
//!
//! * [`ClientTunnel::request`] — an in-process request API for Rust callers.
//! * [`start_local_proxy`] — a loopback HTTP/1.1 proxy, so any local application (curl, a
//!   browser, `wrath-client`) can use the tunnel with no code changes at all.
//!
//! # Threat model
//!
//! The relay is untrusted. It is assumed to be able to read every byte, rewrite every byte,
//! replay old bytes, delay bytes, and to run several honest-looking endpoints at once. The
//! defences are, in the order they are applied by [`ClientTunnel::connect`]:
//!
//! 1. **An admission ticket.** [`ClientTunnelConfig::admission_ticket`] is a credential the hub's
//!    Ed25519 identity key signed for *this* device. The relay verifies it before it allocates a
//!    slot, so an unauthenticated peer costs the relay a signature check and nothing else. A
//!    refusal arrives as [`crate::wire::RelayControl::ClientRejected`] and becomes
//!    [`RelayError::AdmissionTicket`].
//! 2. **Key pinning.** [`ClientTunnelConfig::hub_noise_pubkey`] is the only trust anchor. The
//!    relay tells the client which Noise static it *believes* the hub has
//!    ([`crate::wire::RelayControl::ClientAdmitted::hub_x25519_pubkey`]); that value is
//!    **untrusted**, and this module refuses the connection unless it equals the pinned key — or
//!    unless the hub's own signed registration declared the pinned key as the previous
//!    generation it still accepts during a rotation grace window
//!    ([`crate::wire::RelayControl::ClientAdmitted::previous_x25519_pubkey`]). A relay that
//!    substituted a responder of its own choosing dies here, before a single Noise message is
//!    produced.
//! 3. **Noise XK.** `Noise_XK_25519_ChaChaPoly_SHA256`
//!    ([`crate::crypto::NoiseInitiator`]) authenticates the hub through the pinned static key and
//!    sends this device's own static key **encrypted**, so the relay never learns which enrolled
//!    device connected.
//! 4. **AEAD with per-direction keys and strictly contiguous counters.** Everything after the
//!    handshake is ChaCha20-Poly1305 sealed by [`crate::crypto::NoiseTransport`], which rejects
//!    replays, gaps and out-of-order frames, and pads every payload to a fixed bucket so the
//!    relay cannot read a request's exact size.
//!
//! Nothing in this module ever logs or embeds a header value, a URI containing a query string, a
//! request or response body, or key material.
//!
//! # Keepalive
//!
//! The relay resets a connection's idle deadline only on frames it forwards, so a client holding
//! an open SSE stream — and therefore sending nothing — would be reaped at the relay's
//! `idle_timeout`. The writer task therefore also emits a relay-level keepalive on the raw
//! WebSocket every [`ClientTunnelConfig::keepalive_interval`]. It is never sealed, carries no
//! payload and is never forwarded, so the hub never sees it.

mod state;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::stream::SplitSink;
use futures_util::{SinkExt, Stream, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};

use crate::crypto::{ClientAdmissionTicket, DeviceKeypair, NoiseInitiator};
use crate::error::RelayError;
use crate::http1;
use crate::wire::{self, NoiseHandshakeFrame, RelayControl, TunnelMessage};

use state::{DeliveryFailure, TunnelCore, TunnelEffect, TunnelEvent, TunnelSnapshot};

// ---------------------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------------------

/// Bounded queue of sealed frames waiting to reach the socket.
const WRITER_QUEUE: usize = 64;

/// Bounded queue of inbound tunnel messages per open stream.
const STREAM_QUEUE: usize = 32;

/// Longest accepted HTTP method token.
const MAX_METHOD_LEN: usize = 16;

/// Longest accepted request target.
const MAX_URI_LEN: usize = 2048;

/// How long a loopback proxy connection may take to deliver its request head.
const LOCAL_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Fixed, credential-free reason sent with a [`TunnelMessage::StreamReset`] when this client
/// gives up on a stream.
const STREAM_ABANDONED_REASON: &str = "client abandoned the stream";

/// Smallest accepted `keepalive_interval`.
const MIN_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(1);

/// Largest accepted `keepalive_interval`.
const MAX_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// The concrete WebSocket stream type a client tunnel runs over.
type WsStream = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

// ---------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------

/// Configuration for [`ClientTunnel::connect`].
///
/// It is deliberately not `Clone`: it owns a device secret key, and a secret that can be copied
/// by accident is a secret that ends up somewhere it should not.
#[derive(Debug)]
pub struct ClientTunnelConfig {
    /// Base relay URL, for example `wss://relay.example` (no path, no query).
    ///
    /// Validated by [`wire::validate_relay_url`] with [`Self::allow_loopback_ws`], so plaintext
    /// `ws://` is only ever dialled to a strictly loopback host and only when the operator said
    /// so.
    pub relay_url: String,

    /// Whether a plaintext `ws://` relay on a strictly loopback host may be dialled.
    ///
    /// Defaults to `false` in [`ClientTunnelConfig::default`].
    pub allow_loopback_ws: bool,

    /// Trust anchors for a `wss://` relay.
    ///
    /// Required for `wss://`: there is no implicit "trust the public web PKI" here, so a
    /// self-hoster pins their relay's CA (see [`wire::root_store_from_pem`]). Ignored for a
    /// loopback `ws://` relay.
    pub tls_root_certs: Option<Arc<rustls::RootCertStore>>,

    /// The home hub's opaque routing id (43 base64url characters).
    ///
    /// It is derived from the hub's Ed25519 identity key, which the invite carries, and it is
    /// never taken from the relay.
    pub hub_id: String,

    /// The home hub's Noise static X25519 public key.
    ///
    /// **This is the trust anchor.** It is never taken from the relay, from the handshake or
    /// from any server response. [`crate::wire::RelayControl::ClientAdmitted`] repeats it, and
    /// this module refuses the connection unless the two agree — a relay that pointed the
    /// client at a responder of its own choosing is caught before a Noise message exists.
    pub hub_noise_pubkey: [u8; 32],

    /// This device's Noise static keypair, whose possession is proven inside Noise message 3.
    pub device_keypair: DeviceKeypair,

    /// The admission ticket the hub issued for this device.
    ///
    /// A ticket is short-lived, single-use and bound to one hub and one device key. The relay
    /// verifies it before it allocates a slot at all.
    pub admission_ticket: ClientAdmissionTicket,

    /// Largest number of concurrently open tunnel streams.
    pub max_streams: usize,

    /// Largest number of concurrently served loopback proxy connections.
    pub max_concurrent_proxy_connections: usize,

    /// Deadline for the whole admission and Noise handshake once the socket is open.
    pub handshake_timeout: Duration,

    /// Deadline for a response head after a request has been queued.
    pub request_timeout: Duration,

    /// Deadline for the TCP + WebSocket connect to the relay.
    pub connect_timeout: Duration,

    /// How often the client sends a relay-level keepalive on the raw WebSocket.
    ///
    /// It MUST be well below the relay's `idle_timeout`. A keepalive carries no payload, is
    /// never sealed and is never forwarded, so the hub never sees it.
    pub keepalive_interval: Duration,
}

impl Default for ClientTunnelConfig {
    /// Bounded defaults. `allow_loopback_ws` is **false**: a caller must opt in to plaintext.
    ///
    /// The key material fields are left empty; a caller must supply a hub id, a pinned hub Noise
    /// key, a device keypair and a ticket, so there is no way to build a usable configuration by
    /// accident.
    fn default() -> Self {
        Self {
            relay_url: String::new(),
            allow_loopback_ws: false,
            tls_root_certs: None,
            hub_id: String::new(),
            hub_noise_pubkey: [0u8; 32],
            device_keypair: DeviceKeypair::generate().unwrap_or_else(|_| {
                // `generate` only fails when the OS CSPRNG is unavailable, which is a
                // configuration-time catastrophe rather than something to paper over: a
                // predictable device key would be worse than no device key at all.
                panic!("the operating system random number generator is unavailable")
            }),
            admission_ticket: ClientAdmissionTicket {
                hub_id: String::new(),
                ticket_id: [0u8; 16],
                device_key_hash: [0u8; 32],
                expires_at_unix: 0,
                signature: [0u8; 64],
            },
            max_streams: 8,
            max_concurrent_proxy_connections: 8,
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(30),
        }
    }
}

impl ClientTunnelConfig {
    /// Rejects a configuration that could not be served safely.
    ///
    /// Called before any I/O happens, so a bad configuration can never open a socket.
    pub fn validate(&self) -> Result<(), RelayError> {
        wire::validate_relay_url(&self.relay_url, self.allow_loopback_ws)?;
        if wire::relay_url_scheme(&self.relay_url) == Some("wss") && self.tls_root_certs.is_none() {
            return Err(RelayError::InvalidConfig(
                "a wss:// relay URL requires tls_root_certs; there is no implicit trust store"
                    .to_string(),
            ));
        }

        wire::validate_hub_id(&self.hub_id)?;
        if self.hub_noise_pubkey.iter().all(|byte| *byte == 0) {
            return Err(RelayError::InvalidConfig(
                "hub_noise_pubkey is all zero; a pinned key is required".to_string(),
            ));
        }
        // A ticket that names another hub, or another device, would be refused by the relay
        // anyway. Catching it here turns a mysterious connection failure into a clear
        // configuration error.
        if self.admission_ticket.hub_id != self.hub_id {
            return Err(RelayError::InvalidConfig(
                "the admission ticket was issued for a different hub".to_string(),
            ));
        }
        if self.admission_ticket.device_key_hash != self.device_keypair.public_key().key_hash() {
            return Err(RelayError::InvalidConfig(
                "the admission ticket was issued for a different device key".to_string(),
            ));
        }

        if self.max_streams == 0 {
            return Err(RelayError::InvalidConfig(
                "max_streams must be at least 1".to_string(),
            ));
        }
        if self.max_streams > wire::MAX_TUNNEL_STREAMS {
            return Err(RelayError::InvalidConfig(format!(
                "max_streams must not exceed {}",
                wire::MAX_TUNNEL_STREAMS
            )));
        }
        if self.max_concurrent_proxy_connections == 0 {
            return Err(RelayError::InvalidConfig(
                "max_concurrent_proxy_connections must be at least 1".to_string(),
            ));
        }
        for (name, value) in [
            ("handshake_timeout", self.handshake_timeout),
            ("request_timeout", self.request_timeout),
            ("connect_timeout", self.connect_timeout),
        ] {
            if value.is_zero() {
                return Err(RelayError::InvalidConfig(format!(
                    "{name} must be greater than zero"
                )));
            }
        }
        if self.keepalive_interval < MIN_KEEPALIVE_INTERVAL
            || self.keepalive_interval > MAX_KEEPALIVE_INTERVAL
        {
            return Err(RelayError::InvalidConfig(format!(
                "keepalive_interval must be between {}s and {}s",
                MIN_KEEPALIVE_INTERVAL.as_secs(),
                MAX_KEEPALIVE_INTERVAL.as_secs()
            )));
        }
        Ok(())
    }

    /// Builds the WebSocket connector this configuration permits.
    fn connector(&self) -> Result<tokio_tungstenite::Connector, RelayError> {
        let roots = match wire::relay_url_scheme(&self.relay_url) {
            Some("wss") => self.tls_root_certs.clone().ok_or_else(|| {
                RelayError::InvalidConfig(
                    "a wss:// relay URL requires tls_root_certs".to_string(),
                )
            })?,
            // Never consulted: `websocket_connector` returns a plaintext connector for a
            // validated `ws://` loopback URL.
            _ => Arc::new(rustls::RootCertStore::empty()),
        };
        wire::websocket_connector(&self.relay_url, self.allow_loopback_ws, roots)
    }
}

// ---------------------------------------------------------------------------------------
// Requests and responses
// ---------------------------------------------------------------------------------------

/// One HTTP request to send through the tunnel.
///
/// `Debug` is hand-written: it prints the method, the request path, the header *count* and the
/// body *length*, never a header value or a body byte.
#[derive(Clone, PartialEq, Eq)]
pub struct TunnelHttpRequest {
    /// HTTP method: 1 to 16 upper-case ASCII letters.
    pub method: String,
    /// Request target in origin form, for example `/v1/paths?x=1`.
    pub uri: String,
    /// Request headers in wire order.
    ///
    /// May contain credentials: they only ever exist inside an AEAD-sealed frame, and are never
    /// logged.
    pub headers: Vec<(String, String)>,
    /// Request body, at most [`wire::MAX_REQUEST_BODY_BYTES`].
    pub body: Vec<u8>,
}

impl fmt::Debug for TunnelHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelHttpRequest")
            .field("method", &self.method)
            .field("path", &wire::redact_query(&self.uri))
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// A streaming HTTP response received through the tunnel.
pub struct TunnelHttpResponse {
    /// HTTP status code reported by the hub.
    status: u16,
    /// Response headers in wire order.
    headers: Vec<(String, String)>,
    /// Inbound messages for this stream.
    body: mpsc::Receiver<TunnelMessage>,
    /// Session state: deregistering the stream and sending a reset both go through it.
    shared: Arc<Shared>,
    /// Stream id, used to deregister and to address a reset.
    stream_id: u32,
    phase: ResponsePhase,
}

enum ResponsePhase {
    Streaming,
    Closed { outcome: ResponseOutcome },
}

#[derive(Debug)]
enum ResponseOutcome {
    Complete,
    Reset,
    Abandoned,
}

impl TunnelHttpResponse {
    /// Next body chunk. `None` means the body is complete. `Some(Err(..))` is a stream abort.
    pub async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, RelayError>> {
        if matches!(self.phase, ResponsePhase::Closed { .. }) {
            return None;
        }
        match self.body.recv().await {
            Some(TunnelMessage::HttpResponseBody { data, .. }) => Some(Ok(data)),
            Some(TunnelMessage::HttpResponseEnd { .. }) => {
                self.close(ResponseOutcome::Complete);
                None
            }
            Some(TunnelMessage::StreamReset { reason, .. }) => {
                self.close(ResponseOutcome::Reset);
                Some(Err(RelayError::Http(wire::sanitize_untrusted_text(&reason))))
            }
            Some(_) => {
                self.abandon();
                Some(Err(RelayError::InvalidMessage(
                    "unexpected tunnel message on a response stream".to_string(),
                )))
            }
            None => {
                self.abandon();
                Some(Err(RelayError::RelayClosed(
                    "tunnel stream ended before the response body completed".to_string(),
                )))
            }
        }
    }

    fn close(&mut self, outcome: ResponseOutcome) {
        if matches!(self.phase, ResponsePhase::Streaming) {
            // TunnelCore already removes the slot for a peer end or reset.
            // A local failure must release it and stop the hub immediately.
            if matches!(outcome, ResponseOutcome::Abandoned) {
                self.shared.abandon_stream(self.stream_id);
            }
            self.body.close();
            self.phase = ResponsePhase::Closed { outcome };
        }
    }

    fn abandon(&mut self) {
        self.close(ResponseOutcome::Abandoned);
    }

    /// Collects the whole body, failing if it exceeds `max_bytes`.
    pub async fn collect_body(mut self, max_bytes: usize) -> Result<Vec<u8>, RelayError> {
        let mut out: Vec<u8> = Vec::new();
        while let Some(chunk) = self.next_chunk().await {
            let chunk = chunk?;
            let total = out
                .len()
                .checked_add(chunk.len())
                .ok_or(RelayError::FrameTooLarge {
                    actual: usize::MAX,
                    limit: max_bytes,
                })?;
            if total > max_bytes {
                return Err(RelayError::FrameTooLarge {
                    actual: total,
                    limit: max_bytes,
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Returns the first header whose name matches `name` case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The HTTP status code the hub reported for this response.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The response headers in wire order.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
}

impl Drop for TunnelHttpResponse {
    fn drop(&mut self) {
        self.abandon();
    }
}

impl fmt::Debug for TunnelHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelHttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field(
                "outcome",
                &match &self.phase {
                    ResponsePhase::Streaming => None,
                    ResponsePhase::Closed { outcome } => Some(outcome),
                },
            )
            .finish_non_exhaustive()
    }
}

/// Validates one request, failing closed before anything is sealed or sent.
fn validate_request(req: &TunnelHttpRequest) -> Result<(), RelayError> {
    if req.method.is_empty() || req.method.len() > MAX_METHOD_LEN {
        return Err(RelayError::InvalidMessage(format!(
            "method must be 1 to {MAX_METHOD_LEN} bytes, got {}",
            req.method.len()
        )));
    }
    if !req.method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(RelayError::InvalidMessage(
            "method must be upper-case ASCII letters".to_string(),
        ));
    }

    if req.uri.is_empty() || req.uri.len() > MAX_URI_LEN {
        return Err(RelayError::InvalidMessage(format!(
            "uri must be 1 to {MAX_URI_LEN} bytes, got {}",
            req.uri.len()
        )));
    }
    if !req.uri.starts_with('/') {
        return Err(RelayError::InvalidMessage(
            "uri must be in origin form and start with '/'".to_string(),
        ));
    }
    if req.uri.starts_with("//") {
        return Err(RelayError::InvalidMessage(
            "uri must not be in protocol-relative form".to_string(),
        ));
    }
    if req
        .uri
        .bytes()
        .any(|b| matches!(b, b' ' | 0x00..=0x1F | 0x7F))
    {
        return Err(RelayError::InvalidMessage(
            "uri must not contain spaces or control characters".to_string(),
        ));
    }

    if req.headers.len() > wire::MAX_HEADER_COUNT {
        return Err(RelayError::InvalidMessage(format!(
            "at most {} headers are allowed, got {}",
            wire::MAX_HEADER_COUNT,
            req.headers.len()
        )));
    }
    for (name, value) in &req.headers {
        if name.is_empty() {
            return Err(RelayError::InvalidMessage(
                "header name must not be empty".to_string(),
            ));
        }
        if name
            .bytes()
            .any(|b| b == b':' || b == b' ' || b < 0x20 || b == 0x7F)
        {
            return Err(RelayError::InvalidMessage(
                "header name must not contain a colon, a space or a control character"
                    .to_string(),
            ));
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0x00) {
            return Err(RelayError::InvalidMessage(
                "header value must not contain CR, LF or NUL".to_string(),
            ));
        }
    }

    if req.body.len() > wire::MAX_REQUEST_BODY_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: req.body.len(),
            limit: wire::MAX_REQUEST_BODY_BYTES,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Shared session state
// ---------------------------------------------------------------------------------------

/// Bounded request-open submission sent to [`SessionTask`].
struct OpenRequest {
    sender: mpsc::Sender<TunnelMessage>,
    head: wire::HttpRequestHead,
    reply: oneshot::Sender<Result<u32, RelayError>>,
}

/// Closes an in-flight admission reply on drop and abandons any stream id already delivered.
struct PendingOpen<'a>(&'a Shared, oneshot::Receiver<Result<u32, RelayError>>);

impl Drop for PendingOpen<'_> {
    fn drop(&mut self) {
        self.1.close();
        if let Ok(Ok(stream_id)) = self.1.try_recv() {
            self.0.abandon_stream(stream_id);
        }
    }
}

/// Synchronous, body-free lifecycle commands sent to [`SessionTask`] (including from `Drop`).
enum ControlCommand {
    AbandonStream { stream_id: u32 },
    Close(RelayError),
}

/// Lock-free handle shared by [`ClientTunnel`] and live [`TunnelHttpResponse`]s.
///
/// All mutable session state — the Noise transport, open stream registry, and close phase — lives
/// inside [`TunnelCore`] and is owned exclusively by [`SessionTask`].
struct Shared {
    config: ClientTunnelConfig,
    req_tx: mpsc::Sender<OpenRequest>,
    ctrl_tx: mpsc::UnboundedSender<ControlCommand>,
    snapshot_rx: watch::Receiver<TunnelSnapshot>,
}

impl Shared {
    fn snapshot(&self) -> TunnelSnapshot {
        *self.snapshot_rx.borrow()
    }

    fn is_closed(&self) -> bool {
        self.snapshot().closed
    }

    /// Atomically checks liveness and `max_streams`, reserves a stream id, seals the request, and
    /// enqueues the sealed frame inside [`SessionTask`].
    async fn open_request(
        &self,
        sender: mpsc::Sender<TunnelMessage>,
        head: wire::HttpRequestHead,
    ) -> Result<u32, RelayError> {
        use mpsc::error::TrySendError;
        let (reply, reply_rx) = oneshot::channel();
        self.req_tx
            .try_send(OpenRequest { sender, head, reply })
            .map_err(|err| match err {
                TrySendError::Full(_) => RelayError::TooManyStreams(self.config.max_streams),
                TrySendError::Closed(_) => RelayError::RelayClosed("tunnel is closed".into()),
            })?;
        let mut pending = PendingOpen(self, reply_rx);
        (&mut pending.1).await.map_err(|_| RelayError::RelayClosed("tunnel is closed".into()))?
    }

    /// Requests that the session task close the tunnel and wake every waiter.
    fn close(&self, reason: RelayError) {
        let _ = self.ctrl_tx.send(ControlCommand::Close(reason));
    }

    /// Deregisters a stream locally **and** tells the hub to stop working on it.
    fn abandon_stream(&self, stream_id: u32) {
        let _ = self.ctrl_tx.send(ControlCommand::AbandonStream { stream_id });
    }
}

// ---------------------------------------------------------------------------------------
// Inbound framing
// ---------------------------------------------------------------------------------------

/// One decoded inbound relay message.
enum Inbound {
    /// A frame the relay itself reads: admission, eviction, a relay-level error.
    Control(RelayControl),
    /// An opaque endpoint frame the relay forwarded from the hub.
    Frame(Vec<u8>),
    /// A legacy relay-level error envelope.
    LegacyError(String),
}

/// Decodes one binary relay message.
fn decode_inbound(data: &[u8]) -> Result<Inbound, RelayError> {
    if data.len() > wire::MAX_FRAME_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: data.len(),
            limit: wire::MAX_FRAME_BYTES,
        });
    }
    if wire::is_relay_control_frame(data) {
        return Ok(Inbound::Control(RelayControl::decode(data)?));
    }
    match wire::RelayToClient::decode(data)? {
        wire::RelayToClient::Frame { frame } => Ok(Inbound::Frame(frame)),
        wire::RelayToClient::Error { reason } => Ok(Inbound::LegacyError(reason)),
    }
}

/// Turns a control frame the relay sent into the error this tunnel fails with.
fn control_error(control: RelayControl) -> RelayError {
    match control {
        RelayControl::Evicted { reason, .. } => {
            RelayError::Evicted(wire::sanitize_untrusted_text(&reason))
        }
        RelayControl::ClientRejected { reason } => {
            RelayError::AdmissionTicket(wire::sanitize_untrusted_text(&reason))
        }
        RelayControl::Error { reason } => {
            RelayError::RelayRejected(wire::sanitize_untrusted_text(&reason))
        }
        other => RelayError::InvalidFrame(format!(
            "unexpected relay control frame on a client tunnel: {}",
            control_kind(&other)
        )),
    }
}

/// Names a control frame for an error message, without printing any of its contents.
fn control_kind(control: &RelayControl) -> &'static str {
    match control {
        RelayControl::ClientHello { .. } => "ClientHello",
        RelayControl::ClientAdmitted { .. } => "ClientAdmitted",
        RelayControl::ClientRejected { .. } => "ClientRejected",
        RelayControl::HubHello { .. } => "HubHello",
        RelayControl::HubChallenge { .. } => "HubChallenge",
        RelayControl::HubRegister { .. } => "HubRegister",
        RelayControl::HubRegistered { .. } => "HubRegistered",
        RelayControl::ClientJoined { .. } => "ClientJoined",
        RelayControl::ClientLeft { .. } => "ClientLeft",
        RelayControl::Evict { .. } => "Evict",
        RelayControl::Evicted { .. } => "Evicted",
        RelayControl::Error { .. } => "Error",
    }
}

// ---------------------------------------------------------------------------------------
// Background tasks
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum DataTurn {
    Inbound,
    Request,
}

/// Polls inbound frames and new requests in alternating priority so neither can starve the other.
async fn next_data_work<S: Stream + Unpin>(
    read: &mut S,
    req_rx: &mut mpsc::Receiver<OpenRequest>,
    turn: DataTurn,
) -> futures_util::future::Either<Option<S::Item>, Option<OpenRequest>> {
    use futures_util::future::Either::{Left, Right};
    match turn {
        DataTurn::Inbound => tokio::select! {
            biased;
            item = read.next() => Left(item),
            req = req_rx.recv() => Right(req),
        },
        DataTurn::Request => tokio::select! {
            biased;
            req = req_rx.recv() => Right(req),
            item = read.next() => Left(item),
        },
    }
}

/// Single-owner task for [`TunnelCore`] and live stream senders: reads inbound WebSocket frames,
/// processes caller commands, publishes [`TunnelSnapshot`]s, and awaits `writer` before `done_tx`.
struct SessionTask {
    core: TunnelCore,
    streams: HashMap<u32, mpsc::Sender<TunnelMessage>>,
    req_rx: mpsc::Receiver<OpenRequest>,
    ctrl_rx: mpsc::UnboundedReceiver<ControlCommand>,
    writer_tx: mpsc::Sender<Vec<u8>>,
    shutdown_tx: watch::Sender<bool>,
    snapshot_tx: watch::Sender<TunnelSnapshot>,
    done_tx: watch::Sender<bool>,
    writer: JoinHandle<()>,
}

impl SessionTask {
    async fn run<S>(mut self, mut read: S)
    where
        S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
    {
        let mut writer_done = false;
        let mut turn = DataTurn::Inbound;
        while !self.core.snapshot().closed {
            // Prioritise writer exit and teardown/abandon control, then alternate inbound and
            // request work so sustained traffic in either direction cannot starve the other.
            let event = tokio::select! {
                biased;
                _ = &mut self.writer, if !writer_done => {
                    writer_done = true;
                    Some(TunnelEvent::WriterFailed(RelayError::RelayClosed(
                        "tunnel writer stopped".to_string(),
                    )))
                }
                ctrl = self.ctrl_rx.recv() => Some(match ctrl {
                    Some(ControlCommand::AbandonStream { stream_id }) => {
                        TunnelEvent::AbandonStream { stream_id }
                    }
                    Some(ControlCommand::Close(reason)) => TunnelEvent::Close(reason),
                    None => TunnelEvent::Close(RelayError::RelayClosed(
                        "tunnel handle dropped".to_string(),
                    )),
                }),
                work = next_data_work(&mut read, &mut self.req_rx, turn) => match work {
                    futures_util::future::Either::Left(item) => {
                        turn = DataTurn::Request;
                        inbound_event(item)
                    }
                    futures_util::future::Either::Right(Some(req)) => {
                        turn = DataTurn::Inbound;
                        self.handle_open_request(req);
                        None
                    }
                    futures_util::future::Either::Right(None) => Some(TunnelEvent::Close(
                        RelayError::RelayClosed("tunnel handle dropped".to_string()),
                    )),
                },
            };
            if let Some(event) = event {
                let effects = self.core.step(event);
                let _ = self.apply_effects(effects);
            }
            tokio::task::coop::consume_budget().await;
        }

        let _ = self.shutdown_tx.send_replace(true);
        drop(self.writer_tx);
        // Dropping `req_rx` wakes every queued `OpenRequest` caller with `RelayClosed`.
        self.req_rx.close();
        drop(self.req_rx);
        self.ctrl_rx.close();
        drop(self.ctrl_rx);
        if !writer_done {
            let _ = self.writer.await;
        }
        let _ = self.done_tx.send_replace(true);
    }

    fn handle_open_request(&mut self, req: OpenRequest) {
        if req.reply.is_closed() {
            return;
        }
        let effects = self.core.step(TunnelEvent::OpenRequest { head: req.head });
        if let Some(result) = self.apply_effects(effects) {
            if let Ok(stream_id) = result {
                self.streams.insert(stream_id, req.sender);
            }
            if let Err(Ok(stream_id)) = req.reply.send(result) {
                let abandon = self.core.step(TunnelEvent::AbandonStream { stream_id });
                let _ = self.apply_effects(abandon);
            }
        }
    }

    /// Executes reducer effects, always publishing the latest snapshot before delivering frames,
    /// releasing any stream sender, or signalling shutdown so woken callers see current state.
    fn apply_effects(&mut self, effects: Vec<TunnelEffect>) -> Option<Result<u32, RelayError>> {
        let mut pending = VecDeque::from(effects);
        let mut send_err = None;
        let mut opened = None;
        while let Some(effect) = pending.pop_front() {
            match effect {
                TunnelEffect::SendSealed(frame) => {
                    if let Err(err) = self.writer_tx.try_send(frame) {
                        let (close_err, caller_err) = writer_send_errors(err);
                        send_err = Some(caller_err);
                        pending.extend(self.core.step(TunnelEvent::WriterFailed(close_err)));
                    }
                }
                TunnelEffect::Deliver { stream_id, message, terminal } => {
                    use mpsc::error::TrySendError;
                    self.snapshot_tx.send_replace(self.core.snapshot());
                    let sender = if terminal {
                        self.streams.remove(&stream_id)
                    } else {
                        self.streams.get(&stream_id).cloned()
                    };
                    let failure = match sender.as_ref().map(|tx| tx.try_send(message)) {
                        Some(Ok(())) | None => None,
                        Some(Err(TrySendError::Full(_))) => Some(DeliveryFailure::Full),
                        Some(Err(TrySendError::Closed(_))) => Some(DeliveryFailure::Closed),
                    };
                    if let Some(reason) = failure {
                        let ev = TunnelEvent::StreamDeliveryFailed { stream_id, reason };
                        pending.extend(self.core.step(ev));
                        self.snapshot_tx.send_replace(self.core.snapshot());
                    }
                }
                TunnelEffect::ReleaseStream { stream_id } => {
                    self.snapshot_tx.send_replace(self.core.snapshot());
                    self.streams.remove(&stream_id);
                }
                TunnelEffect::ReleaseAllStreams => {
                    self.snapshot_tx.send_replace(self.core.snapshot());
                    self.streams.clear();
                }
                TunnelEffect::RequestOpened(result) => opened = Some(result),
                TunnelEffect::SignalShutdown => {
                    self.snapshot_tx.send_replace(self.core.snapshot());
                    let _ = self.shutdown_tx.send_replace(true);
                }
                TunnelEffect::LogClosed(reason) => tracing::warn!(error = %reason, "client tunnel closed"),
                TunnelEffect::LogStreamOverflow { stream_id } => tracing::warn!(
                    stream_id,
                    "dropping a tunnel stream whose bounded queue overflowed"
                ),
            }
        }
        self.snapshot_tx.send_replace(self.core.snapshot());
        match (send_err, opened) {
            (Some(err), Some(_)) => Some(Err(err)),
            (_, other) => other,
        }
    }
}

fn inbound_event(
    item: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> Option<TunnelEvent> {
    let Some(item) = item else {
        return Some(TunnelEvent::Close(RelayError::RelayClosed(
            "relay closed the websocket".to_string(),
        )));
    };
    let data = match item {
        Ok(Message::Binary(data)) => data,
        // Tungstenite answers pings itself; they carry no tunnel data.
        Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => return None,
        Ok(Message::Close(_)) => {
            return Some(TunnelEvent::Close(RelayError::RelayClosed(
                "relay closed the websocket".to_string(),
            )));
        }
        Ok(Message::Text(_)) | Ok(Message::Frame(_)) => {
            return Some(TunnelEvent::Close(RelayError::InvalidFrame(
                "relay sent a non-binary websocket message".to_string(),
            )));
        }
        Err(err) => return Some(TunnelEvent::Close(RelayError::websocket(err))),
    };
    let event = match decode_inbound(&data) {
        Ok(Inbound::Control(control)) => TunnelEvent::Close(control_error(control)),
        Ok(Inbound::LegacyError(reason)) => TunnelEvent::Close(RelayError::RelayClosed(
            wire::sanitize_untrusted_text(&reason),
        )),
        Ok(Inbound::Frame(frame)) => TunnelEvent::InboundFrame(frame),
        Err(err) => TunnelEvent::Close(err),
    };
    Some(event)
}


/// Maps a failed non-blocking enqueue of an already-sealed frame to `(close_err, caller_err)`.
/// Once sealed, a frame cannot be dropped without leaving a permanent Noise counter gap.
fn writer_send_errors(err: mpsc::error::TrySendError<Vec<u8>>) -> (RelayError, RelayError) {
    match err {
        mpsc::error::TrySendError::Full(_) => (
            RelayError::ResourceExhausted(
                "tunnel writer queue is full; closing the session rather than leaving a gap in the frame counter sequence".to_string(),
            ),
            RelayError::ResourceExhausted("tunnel writer queue is full".to_string()),
        ),
        mpsc::error::TrySendError::Closed(_) => (
            RelayError::RelayClosed("tunnel writer stopped".to_string()),
            RelayError::RelayClosed("tunnel writer stopped".to_string()),
        ),
    }
}

/// Writes sealed frames to the socket.
///
/// The task never inspects a frame: everything it is handed was already sealed by
/// [`TunnelCore`], so no plaintext ever passes through this queue.
///
/// The same task sends the relay-level keepalive, because it is the only thing that may touch
/// the sink. A keepalive is written on the **raw** WebSocket: it is never sealed, carries no
/// payload, is consumed by the relay and is never forwarded, so the hub never sees it.
async fn writer_task(
    mut sink: SplitSink<WsStream, Message>,
    mut frames: mpsc::Receiver<Vec<u8>>,
    mut shutdown: watch::Receiver<bool>,
    keepalive_interval: Duration,
) {
    let mut next_keepalive = tokio::time::Instant::now() + keepalive_interval;
    loop {
        if *shutdown.borrow() {
            break;
        }
        let now = tokio::time::Instant::now();
        if now >= next_keepalive {
            if sink
                .send(Message::binary(wire::encode_client_keepalive()))
                .await
                .is_err()
            {
                break;
            }
            if sink.flush().await.is_err() {
                break;
            }
            next_keepalive = now + keepalive_interval;
            continue;
        }
        let wait = next_keepalive.saturating_duration_since(tokio::time::Instant::now());
        let frame = tokio::select! {
            biased;
            _ = shutdown.wait_for(|&stop| stop) => break,
            _ = tokio::time::sleep(wait) => continue,
            frame = frames.recv() => match frame {
                Some(frame) => frame,
                None => break,
            },
        };
        if sink.send(Message::binary(frame)).await.is_err() {
            break;
        }
        if sink.flush().await.is_err() {
            break;
        }
    }

    let _ = sink.send(Message::Close(None)).await;
    let _ = sink.flush().await;
}

// ---------------------------------------------------------------------------------------
// The tunnel
// ---------------------------------------------------------------------------------------

/// A verified, end-to-end encrypted client session with a home hub.
///
/// Obtained from [`ClientTunnel::connect`], which performs and verifies admission, the pinned
/// key and the Noise handshake before returning. Every method fails closed once the tunnel is
/// closed.
pub struct ClientTunnel {
    shared: Arc<Shared>,
    done_rx: watch::Receiver<bool>,
}

impl ClientTunnel {
    /// Connects, presents the admission ticket, verifies the pinned hub key, completes the Noise
    /// XK handshake and starts the reader/writer tasks.
    ///
    /// The order of operations is the security argument:
    ///
    /// 1. validate the configuration (no I/O yet);
    /// 2. dial the relay under `connect_timeout`;
    /// 3. send [`crate::wire::RelayControl::ClientHello`] and read the relay's answer — a
    ///    [`crate::wire::RelayControl::ClientRejected`] becomes
    ///    [`RelayError::AdmissionTicket`];
    /// 4. compare the hub Noise key the relay *claims* with the one this client **pinned**; a
    ///    mismatch ends the connection before a Noise message exists;
    /// 5. run `Noise_XK_25519_ChaChaPoly_SHA256`: message 1 out, message 2 in (which only the
    ///    holder of the pinned static key could have produced), message 3 out (this device's
    ///    static key, encrypted);
    /// 6. only then start serving requests.
    pub async fn connect(config: ClientTunnelConfig) -> Result<Arc<Self>, RelayError> {
        config.validate()?;
        let url = wire::build_relay_url(
            &config.relay_url,
            wire::RelayRole::Client,
            config.allow_loopback_ws,
        )?;
        let connector = config.connector()?;

        // The relay is untrusted, so cap what it can make this process allocate before a single
        // byte is read.
        let ws_config = WebSocketConfig::default()
            .read_buffer_size(wire::MAX_FRAME_BYTES)
            .max_message_size(Some(wire::MAX_FRAME_BYTES))
            .max_frame_size(Some(wire::MAX_FRAME_BYTES));

        let dial = tokio_tungstenite::connect_async_tls_with_config(
            url.as_str(),
            Some(ws_config),
            false,
            Some(connector),
        );
        let (mut ws, _response) = tokio::time::timeout(config.connect_timeout, dial)
            .await
            .map_err(|_| RelayError::Timeout("relay connect timed out".to_string()))?
            .map_err(RelayError::websocket)?;

        let deadline = tokio::time::Instant::now() + config.handshake_timeout;

        // Admission. The ticket is the credential that gets this device a slot at all.
        let hello = RelayControl::ClientHello {
            hub_id: config.hub_id.clone(),
            ticket: config.admission_ticket.clone(),
        };
        let encoded = hello.encode()?;
        ws.send(Message::binary(encoded))
            .await
            .map_err(RelayError::websocket)?;
        ws.flush().await.map_err(RelayError::websocket)?;

        let (session_id, hub_id, claimed_key, claimed_previous) =
            match next_inbound(&mut ws, deadline).await? {
                Inbound::Control(RelayControl::ClientAdmitted {
                    session_id,
                    hub_id,
                    hub_x25519_pubkey,
                    previous_x25519_pubkey,
                }) => (
                    session_id,
                    hub_id,
                    hub_x25519_pubkey,
                    previous_x25519_pubkey,
                ),
                Inbound::Control(control) => return Err(control_error(control)),
                Inbound::LegacyError(reason) => {
                    return Err(RelayError::RelayRejected(wire::sanitize_untrusted_text(
                        &reason,
                    )))
                }
                Inbound::Frame(_) => {
                    return Err(RelayError::InvalidFrame(
                        "expected an admission answer, got an endpoint frame".to_string(),
                    ))
                }
            };
        let _ = session_id;

        // Pin check. `claimed_key` is the relay's word and nothing more.
        if hub_id != config.hub_id {
            return Err(RelayError::IdentityVerification(
                "the relay routed this client to a different hub".to_string(),
            ));
        }
        // The relay's claim must either be the pinned key, or name the pinned key as the
        // generation this hub still accepts. The previous generation is not the relay's word
        // alone: the hub signed it inside its registration proof, and the relay only relays it.
        // Either way Noise XK below runs against the **pinned** key, so a relay that named a
        // responder of its own choosing still dies at message 2.
        let pinned = config.hub_noise_pubkey;
        let pin_ok = claimed_key == pinned || claimed_previous == Some(pinned);
        if !pin_ok {
            return Err(RelayError::IdentityVerification(
                "the relay named a hub noise key that does not match the pinned key".to_string(),
            ));
        }

        // Noise XK against the **pinned** key, never against the relay's claim.
        let mut initiator = NoiseInitiator::new(&config.hub_noise_pubkey, &config.device_keypair)?;
        let message_1 = initiator.write_message_1()?;
        send_endpoint_frame(&mut ws, &message_1.encode_frame()).await?;

        let message_2 = match next_inbound(&mut ws, deadline).await? {
            Inbound::Frame(frame) => NoiseHandshakeFrame::decode_frame(&frame)?,
            Inbound::Control(control) => return Err(control_error(control)),
            Inbound::LegacyError(reason) => {
                return Err(RelayError::RelayRejected(wire::sanitize_untrusted_text(
                    &reason,
                )))
            }
        };
        initiator.read_message_2(&message_2)?;

        let message_3 = initiator.write_message_3()?;
        send_endpoint_frame(&mut ws, &message_3.encode_frame()).await?;

        let transport = initiator.finish()?;

        let (sink, stream) = ws.split();
        let (writer_tx, writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (req_tx, req_rx) = mpsc::channel(config.max_streams.max(1));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (done_tx, done_rx) = watch::channel(false);
        let core = TunnelCore::new(transport, config.max_streams);
        let (snapshot_tx, snapshot_rx) = watch::channel(core.snapshot());
        let keepalive_interval = config.keepalive_interval;

        let shared = Arc::new(Shared {
            config,
            req_tx,
            ctrl_tx,
            snapshot_rx,
        });

        let writer = tokio::spawn(writer_task(sink, writer_rx, shutdown_rx, keepalive_interval));
        tokio::spawn(
            SessionTask {
                core,
                streams: HashMap::new(),
                req_rx,
                ctrl_rx,
                writer_tx,
                shutdown_tx,
                snapshot_tx,
                done_tx,
                writer,
            }
            .run(stream),
        );

        Ok(Arc::new(Self { shared, done_rx }))
    }

    /// Sends one request and returns once the response head arrives.
    ///
    /// The body is streamed: see [`TunnelHttpResponse::next_chunk`].
    pub async fn request(&self, req: TunnelHttpRequest) -> Result<TunnelHttpResponse, RelayError> {
        if self.shared.is_closed() {
            return Err(RelayError::RelayClosed("tunnel is closed".to_string()));
        }
        validate_request(&req)?;

        let (tx, mut rx) = mpsc::channel::<TunnelMessage>(STREAM_QUEUE);
        let head = wire::HttpRequestHead::new(&req.method, &req.uri, req.headers.clone(), &req.body);
        let deadline = tokio::time::Instant::now().checked_add(self.shared.config.request_timeout);
        let stream_id = timeout_until(deadline, self.shared.open_request(tx, head))
            .await
            .map_err(|_| RelayError::Timeout("timed out waiting to open the request stream".into()))??;

        match timeout_until(deadline, rx.recv()).await {
            Ok(Some(TunnelMessage::HttpResponseHead { head, .. })) => Ok(TunnelHttpResponse {
                status: head.status,
                headers: head.headers,
                body: rx,
                shared: Arc::clone(&self.shared),
                stream_id,
                phase: ResponsePhase::Streaming,
            }),
            other => {
                self.shared.abandon_stream(stream_id);
                Err(match other {
                    Err(_) => RelayError::Timeout("timed out waiting for the response head".into()),
                    Ok(None) => RelayError::RelayClosed(
                        "tunnel closed before the response head arrived".into(),
                    ),
                    Ok(Some(_)) => RelayError::InvalidMessage(
                        "expected a response head as the first message on a stream".into(),
                    ),
                })
            }
        }
    }

    /// Closes the tunnel and every open stream, waiting until background tasks finish.
    pub async fn shutdown(&self) {
        self.shared.close(RelayError::RelayClosed(
            "tunnel shut down by the caller".to_string(),
        ));
        let mut done = self.done_rx.clone();
        let _ = done.wait_for(|&finished| finished).await;
    }

    /// Returns `true` once the tunnel has failed or been shut down.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    /// Number of currently registered streams.
    #[must_use]
    pub fn open_stream_count(&self) -> usize {
        self.shared.snapshot().open_streams
    }

    /// The configuration this tunnel was built from.
    #[must_use]
    pub fn config(&self) -> &ClientTunnelConfig {
        &self.shared.config
    }

    /// Number of inbound messages that referenced a stream id this client does not have.
    #[must_use]
    pub fn unknown_stream_frame_count(&self) -> u64 {
        self.shared.snapshot().unknown_stream_frames
    }

    /// Number of inbound messages dropped because a stream's bounded queue was full.
    #[must_use]
    pub fn dropped_stream_frame_count(&self) -> u64 {
        self.shared.snapshot().dropped_stream_frames
    }
}

impl Drop for ClientTunnel {
    fn drop(&mut self) {
        self.shared.close(RelayError::RelayClosed(
            "tunnel handle dropped".to_string(),
        ));
    }
}

impl fmt::Debug for ClientTunnel {
    /// Prints only routing and liveness facts.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTunnel")
            .field("hub_id", &self.shared.config.hub_id)
            .field("closed", &self.is_closed())
            .field("open_streams", &self.open_stream_count())
            .finish_non_exhaustive()
    }
}

/// Awaits `fut` until `deadline`, or without a timer when `checked_add` overflowed.
async fn timeout_until<T>(
    deadline: Option<tokio::time::Instant>,
    fut: impl std::future::Future<Output = T>,
) -> Result<T, tokio::time::error::Elapsed> {
    match deadline {
        Some(at) => tokio::time::timeout_at(at, fut).await,
        None => Ok(fut.await),
    }
}

/// Writes one endpoint frame, which the relay forwards blindly.
async fn send_endpoint_frame(ws: &mut WsStream, frame: &[u8]) -> Result<(), RelayError> {
    ws.send(Message::binary(frame.to_vec()))
        .await
        .map_err(RelayError::websocket)?;
    ws.flush().await.map_err(RelayError::websocket)
}

/// Reads the next decoded relay message, under one absolute deadline.
async fn next_inbound(
    ws: &mut WsStream,
    deadline: tokio::time::Instant,
) -> Result<Inbound, RelayError> {
    loop {
        let next = tokio::time::timeout_at(deadline, ws.next())
            .await
            .map_err(|_| RelayError::Timeout("relay handshake timed out".to_string()))?;
        match next {
            None | Some(Ok(Message::Close(_))) => {
                return Err(RelayError::RelayClosed(
                    "relay closed the connection during the handshake".to_string(),
                ))
            }
            Some(Err(err)) => return Err(RelayError::websocket(err)),
            Some(Ok(Message::Binary(data))) => return decode_inbound(&data),
            // Tungstenite answers pings itself; they carry no tunnel data.
            Some(Ok(Message::Text(_)))
            | Some(Ok(Message::Ping(_)))
            | Some(Ok(Message::Pong(_)))
            | Some(Ok(Message::Frame(_))) => continue,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Loopback HTTP proxy
// ---------------------------------------------------------------------------------------

/// A running loopback proxy in front of a [`ClientTunnel`].
pub struct RunningProxy {
    /// The address the proxy actually bound, including the resolved port.
    pub addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl RunningProxy {
    /// Stops the accept loop and drops the listener.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.accept_task.await;
    }
}

impl fmt::Debug for RunningProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningProxy")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// Binds a loopback HTTP proxy in front of `tunnel` and serves it in a background task.
pub async fn start_local_proxy(
    addr: SocketAddr,
    tunnel: Arc<ClientTunnel>,
) -> Result<RunningProxy, RelayError> {
    // Binding the proxy anywhere but loopback would expose the household tunnel to the whole
    // network.
    if !addr.ip().is_loopback() {
        return Err(RelayError::InvalidConfig(
            "proxy must bind a loopback address".to_string(),
        ));
    }
    let max_connections = tunnel.config().max_concurrent_proxy_connections;
    if max_connections == 0 {
        return Err(RelayError::InvalidConfig(
            "max_concurrent_proxy_connections must be at least 1".to_string(),
        ));
    }

    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let permits = Arc::new(Semaphore::new(max_connections));
    let (shutdown, mut shutdown_rx) = watch::channel(false);

    let accept_task = tokio::spawn(async move {
        let tasks: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        loop {
            let accepted = tokio::select! {
                changed = shutdown_rx.changed() => {
                    let _ = changed;
                    break;
                }
                accepted = listener.accept() => accepted,
            };
            let (socket, _peer) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(error = %err, "local proxy accept failed");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                drop(socket);
                continue;
            };
            let tunnel = Arc::clone(&tunnel);
            let handle = tokio::spawn(async move {
                let _permit = permit;
                serve_proxy_connection(socket, tunnel).await;
            });
            let mut guard = tasks.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|task| !task.is_finished());
            guard.push(handle);
        }
        let mut guard = tasks.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for task in guard.drain(..) {
            task.abort();
        }
    });

    Ok(RunningProxy {
        addr: bound,
        shutdown,
        accept_task,
    })
}

/// Serves exactly one HTTP exchange on a loopback connection.
async fn serve_proxy_connection(mut stream: TcpStream, tunnel: Arc<ClientTunnel>) {
    let read = tokio::time::timeout(
        LOCAL_READ_TIMEOUT,
        http1::read_request(
            &mut stream,
            wire::MAX_LOCAL_HEAD_BYTES,
            wire::MAX_REQUEST_BODY_BYTES,
        ),
    )
    .await;

    let parsed = match read {
        Ok(Ok(parsed)) => parsed,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "local proxy rejected a request");
            let _ = http1::write_error_response(&mut stream, 400, "bad request").await;
            let _ = stream.shutdown().await;
            return;
        }
        Err(_) => {
            tracing::debug!("local proxy timed out reading a request head");
            let _ = http1::write_error_response(&mut stream, 400, "bad request").await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let request = TunnelHttpRequest {
        method: parsed.method,
        uri: parsed.uri,
        headers: parsed.headers,
        body: parsed.body,
    };

    let mut response = match tunnel.request(request).await {
        Ok(response) => response,
        Err(RelayError::Timeout(_)) => {
            let _ = http1::write_error_response(&mut stream, 504, "gateway timeout").await;
            let _ = stream.shutdown().await;
            return;
        }
        Err(err) => {
            tracing::debug!(error = %err, "local proxy could not reach the hub");
            let _ = http1::write_error_response(&mut stream, 502, "bad gateway").await;
            let _ = stream.shutdown().await;
            return;
        }
    };

    let mut headers = response.headers.clone();
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("connection"));
    headers.push(("connection".to_string(), "close".to_string()));
    let head = wire::HttpResponseHead {
        status: response.status,
        headers,
    };
    if http1::write_response_head(&mut stream, &head)
        .await
        .is_err()
    {
        response.abandon();
        let _ = stream.shutdown().await;
        return;
    }

    loop {
        match response.next_chunk().await {
            Some(Ok(data)) => {
                if data.is_empty() {
                    continue;
                }
                if http1::write_response_chunk(&mut stream, &data).await.is_err() {
                    break;
                }
            }
            Some(Err(_)) => {
                break;
            }
            None => {
                let _ = http1::write_response_end(&mut stream).await;
                break;
            }
        }
    }
    response.abandon();
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{HubKeypair, NoiseResponder, NoiseTransport};
    use chrono::Duration as ChronoDuration;
    use tokio::net::TcpListener;

    fn hub() -> HubKeypair {
        HubKeypair::generate().expect("csprng")
    }

    fn device() -> DeviceKeypair {
        DeviceKeypair::generate().expect("csprng")
    }

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    fn config(relay_url: &str, hub: &HubKeypair, device: &DeviceKeypair) -> ClientTunnelConfig {
        ClientTunnelConfig {
            relay_url: relay_url.to_string(),
            allow_loopback_ws: true,
            tls_root_certs: None,
            hub_id: hub.hub_id().to_string(),
            hub_noise_pubkey: hub.x25519_public_key(),
            admission_ticket: ClientAdmissionTicket::issue(
                hub,
                &device.public_key(),
                unix_now(),
                ChronoDuration::minutes(5),
            )
            .expect("ticket issues"),
            device_keypair: DeviceKeypair::from_key_material(&device.export_key_material()),
            max_streams: 4,
            max_concurrent_proxy_connections: 4,
            handshake_timeout: Duration::from_millis(600),
            request_timeout: Duration::from_millis(600),
            connect_timeout: Duration::from_millis(600),
            keepalive_interval: Duration::from_secs(1),
        }
    }

    fn request() -> TunnelHttpRequest {
        TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/v1/paths".to_string(),
            headers: vec![("accept".to_string(), "application/json".to_string())],
            body: Vec::new(),
        }
    }

    /// Frames a session sealed, collected instead of written to a socket.
    type FrameSink = Arc<Mutex<Vec<Vec<u8>>>>;

    /// A session with no socket: a real Noise XK handshake, a real transport, and a writer queue
    /// whose frames are collected instead of written.
    ///
    /// Returns the shared state, the frames the client sealed, and the mirrored hub-side
    /// transport that can open them.
    fn test_handshake() -> (ClientTunnelConfig, NoiseTransport, NoiseTransport) {
        let hub_key = hub();
        let device_key = device();
        let mut initiator =
            NoiseInitiator::new(&hub_key.x25519_public_key(), &device_key).expect("initiator");
        let mut responder = NoiseResponder::new(hub_key.noise()).expect("responder");
        let message_1 = initiator.write_message_1().expect("message 1");
        responder.read_message_1(&message_1).expect("read 1");
        let message_2 = responder.write_message_2().expect("message 2");
        initiator.read_message_2(&message_2).expect("read 2");
        let message_3 = initiator.write_message_3().expect("message 3");
        responder.read_message_3(&message_3).expect("read 3");
        let channel = initiator.finish().expect("client transport");
        let hub_side = responder.finish().expect("hub transport");
        let cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        (cfg, channel, hub_side)
    }

    fn spawn_test_shared<S>(
        cfg: ClientTunnelConfig,
        channel: NoiseTransport,
        writer_tx: mpsc::Sender<Vec<u8>>,
        writer: JoinHandle<()>,
        read: S,
    ) -> (Arc<Shared>, watch::Receiver<bool>)
    where
        S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin
            + Send
            + 'static,
    {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (req_tx, req_rx) = mpsc::channel(cfg.max_streams.max(1));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (done_tx, done_rx) = watch::channel(false);
        let core = TunnelCore::new(channel, cfg.max_streams);
        let (snapshot_tx, snapshot_rx) = watch::channel(core.snapshot());
        let shared = Arc::new(Shared {
            config: cfg,
            req_tx,
            ctrl_tx,
            snapshot_rx,
        });
        tokio::spawn(
            SessionTask {
                core,
                streams: HashMap::new(),
                req_rx,
                ctrl_rx,
                writer_tx,
                shutdown_tx,
                snapshot_tx,
                done_tx,
                writer,
            }
            .run(read),
        );
        (shared, done_rx)
    }

    fn spawn_test_tunnel<S>(
        cfg: ClientTunnelConfig,
        channel: NoiseTransport,
        writer_tx: mpsc::Sender<Vec<u8>>,
        writer: JoinHandle<()>,
        read: S,
    ) -> Arc<ClientTunnel>
    where
        S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin
            + Send
            + 'static,
    {
        let (shared, done_rx) = spawn_test_shared(cfg, channel, writer_tx, writer, read);
        Arc::new(ClientTunnel { shared, done_rx })
    }

    fn test_session_with_stream<S>(read: S) -> (Arc<Shared>, FrameSink, NoiseTransport)
    where
        S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin
            + Send
            + 'static,
    {
        let (cfg, channel, hub_side) = test_handshake();
        let (writer_tx, mut rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        // LOCK-JUSTIFICATION: test-only synchronous frame collector read by sealed_frames() outside the writer task.
        let frames = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&frames);
        let writer = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                sink.lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(frame);
            }
        });
        let (shared, _done_rx) = spawn_test_shared(cfg, channel, writer_tx, writer, read);
        (shared, frames, hub_side)
    }

    fn test_session_with_inbound() -> (
        Arc<Shared>,
        FrameSink,
        NoiseTransport,
        mpsc::UnboundedSender<Vec<u8>>,
    ) {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let read = Box::pin(futures_util::stream::unfold(
            inbound_rx,
            |mut rx| async move {
                let bytes = rx.recv().await?;
                Some((Ok(Message::binary(bytes)), rx))
            },
        ));
        let (shared, frames, hub_side) = test_session_with_stream(read);
        (shared, frames, hub_side, inbound_tx)
    }

    fn test_session() -> (Arc<Shared>, FrameSink, NoiseTransport) {
        test_session_with_stream(futures_util::stream::pending())
    }

    async fn wait_for_frames(frames: &FrameSink, expected: usize) -> Vec<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        loop {
            let current = sealed_frames(frames);
            if current.len() >= expected || tokio::time::Instant::now() >= deadline {
                return current;
            }
            tokio::task::yield_now().await;
        }
    }

    fn response_with(shared: Arc<Shared>, messages: Vec<TunnelMessage>) -> TunnelHttpResponse {
        let (tx, rx) = mpsc::channel::<TunnelMessage>(STREAM_QUEUE);
        for message in messages {
            tx.try_send(message).unwrap();
        }
        drop(tx);
        TunnelHttpResponse {
            status: 200,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: rx,
            shared,
            stream_id: 1,
            phase: ResponsePhase::Streaming,
        }
    }

    fn sealed_frames(frames: &FrameSink) -> Vec<Vec<u8>> {
        frames
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    // -- configuration -------------------------------------------------------------------

    #[test]
    fn validate_accepts_a_valid_configuration() {
        let hub_key = hub();
        let device_key = device();
        assert!(config("ws://127.0.0.1:9", &hub_key, &device_key)
            .validate()
            .is_ok());
    }

    #[test]
    fn validate_requires_wss_off_loopback() {
        let hub_key = hub();
        let device_key = device();
        let mut cfg = config("wss://relay.example", &hub_key, &device_key);
        cfg.allow_loopback_ws = false;
        cfg.tls_root_certs = Some(Arc::new(rustls::RootCertStore::empty()));
        assert!(cfg.validate().is_ok());

        let mut plaintext = config("ws://relay.example", &hub_key, &device_key);
        plaintext.allow_loopback_ws = false;
        assert!(matches!(
            plaintext.validate(),
            Err(RelayError::RelayUrl(_))
        ));
    }

    #[test]
    fn validate_requires_tls_roots_for_wss() {
        let hub_key = hub();
        let device_key = device();
        let mut cfg = config("wss://relay.example", &hub_key, &device_key);
        cfg.tls_root_certs = None;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(message)) if message.contains("tls_root_certs")
        ));
    }

    #[test]
    fn validate_rejects_a_bad_relay_url() {
        let hub_key = hub();
        let device_key = device();
        for bad in [
            "http://relay.example",
            "https://relay.example",
            "relay.example",
            "wss://relay.example?role=hub",
            "wss://relay.example#frag",
            "",
        ] {
            let mut cfg = config(bad, &hub_key, &device_key);
            cfg.allow_loopback_ws = true;
            assert!(
                cfg.validate().is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_rejects_a_ticket_for_another_hub_or_device() {
        let hub_key = hub();
        let device_key = device();
        let other_hub = hub();
        let other_device = device();

        let mut wrong_hub = config("ws://127.0.0.1:9", &hub_key, &device_key);
        wrong_hub.admission_ticket = ClientAdmissionTicket::issue(
            &other_hub,
            &device_key.public_key(),
            unix_now(),
            ChronoDuration::minutes(5),
        )
        .expect("issues");
        assert!(matches!(
            wrong_hub.validate(),
            Err(RelayError::InvalidConfig(message))
                if message.contains("different hub")
        ));

        let mut wrong_device = config("ws://127.0.0.1:9", &hub_key, &device_key);
        wrong_device.admission_ticket = ClientAdmissionTicket::issue(
            &hub_key,
            &other_device.public_key(),
            unix_now(),
            ChronoDuration::minutes(5),
        )
        .expect("issues");
        assert!(matches!(
            wrong_device.validate(),
            Err(RelayError::InvalidConfig(message))
                if message.contains("different device key")
        ));
    }

    #[test]
    fn validate_rejects_an_all_zero_pinned_key() {
        let hub_key = hub();
        let device_key = device();
        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.hub_noise_pubkey = [0u8; 32];
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(message)) if message.contains("all zero")
        ));
    }

    #[test]
    fn validate_rejects_out_of_range_bounds() {
        let hub_key = hub();
        let device_key = device();

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.max_streams = 0;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.max_streams = wire::MAX_TUNNEL_STREAMS + 1;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.max_streams = wire::MAX_TUNNEL_STREAMS;
        assert!(cfg.validate().is_ok());

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.max_concurrent_proxy_connections = 0;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));
    }

    #[test]
    fn validate_rejects_zero_durations() {
        let hub_key = hub();
        let device_key = device();
        for mutate in [
            |cfg: &mut ClientTunnelConfig| cfg.handshake_timeout = Duration::ZERO,
            |cfg: &mut ClientTunnelConfig| cfg.request_timeout = Duration::ZERO,
            |cfg: &mut ClientTunnelConfig| cfg.connect_timeout = Duration::ZERO,
        ] {
            let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
            mutate(&mut cfg);
            assert!(matches!(
                cfg.validate(),
                Err(RelayError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn validate_bounds_the_keepalive_interval() {
        let hub_key = hub();
        let device_key = device();

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.keepalive_interval = Duration::from_millis(999);
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.keepalive_interval = Duration::ZERO;
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.keepalive_interval = MAX_KEEPALIVE_INTERVAL + Duration::from_secs(1);
        assert!(matches!(
            cfg.validate(),
            Err(RelayError::InvalidConfig(_))
        ));

        let mut cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        cfg.keepalive_interval = MIN_KEEPALIVE_INTERVAL;
        assert!(cfg.validate().is_ok());
        cfg.keepalive_interval = MAX_KEEPALIVE_INTERVAL;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn the_connector_is_plaintext_only_for_a_validated_loopback_relay() {
        let hub_key = hub();
        let device_key = device();
        let cfg = config("ws://127.0.0.1:9", &hub_key, &device_key);
        assert!(matches!(
            cfg.connector().expect("connector"),
            tokio_tungstenite::Connector::Plain
        ));

        let mut remote = config("ws://relay.example", &hub_key, &device_key);
        remote.allow_loopback_ws = true;
        assert!(matches!(remote.connector(), Err(RelayError::RelayUrl(_))));
    }

    // -- request validation --------------------------------------------------------------

    #[test]
    fn validate_request_rejects_bad_methods() {
        for bad in ["get", "Get", "", "GET1", "GE T"] {
            let mut req = request();
            req.method = bad.to_string();
            assert!(
                matches!(
                    validate_request(&req),
                    Err(RelayError::InvalidMessage(_))
                ),
                "expected method {bad:?} to be rejected"
            );
        }

        let mut req = request();
        req.method = "A".repeat(MAX_METHOD_LEN + 1);
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));
    }

    #[test]
    fn validate_request_rejects_bad_targets() {
        for bad in [
            "",
            "v1/paths",
            "//evil.invalid/v1",
            "/v1/paths with space",
            "/v1/paths\r\nX: 1",
        ] {
            let mut req = request();
            req.uri = bad.to_string();
            assert!(
                matches!(
                    validate_request(&req),
                    Err(RelayError::InvalidMessage(_))
                ),
                "expected uri {bad:?} to be rejected"
            );
        }

        let mut req = request();
        req.uri = format!("/{}", "p".repeat(MAX_URI_LEN));
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));
    }

    #[test]
    fn validate_request_rejects_bad_headers() {
        let mut req = request();
        req.headers = vec![("bad:name".to_string(), "v".to_string())];
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));

        let mut req = request();
        req.headers = vec![("x".to_string(), "v\r\ninjected: 1".to_string())];
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));

        let mut req = request();
        req.headers = vec![("".to_string(), "v".to_string())];
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));

        let mut req = request();
        req.headers = (0..wire::MAX_HEADER_COUNT + 1)
            .map(|i| (format!("x-{i}"), "v".to_string()))
            .collect();
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::InvalidMessage(_))
        ));
    }

    #[test]
    fn validate_request_rejects_an_oversized_body() {
        let mut req = request();
        req.body = vec![0u8; wire::MAX_REQUEST_BODY_BYTES + 1];
        assert!(matches!(
            validate_request(&req),
            Err(RelayError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn validate_request_accepts_a_plain_request() {
        assert!(validate_request(&request()).is_ok());
    }

    #[test]
    fn a_request_debug_never_prints_a_header_value_or_a_query() {
        let mut req = request();
        req.headers = vec![(
            "authorization".to_string(),
            "Bearer sekret-marker".to_string(),
        )];
        req.uri = "/v1/paths?token=sekret-marker".to_string();
        let rendered = format!("{req:?}");
        assert!(!rendered.contains("sekret-marker"), "leaked: {rendered}");
        assert!(rendered.contains("header_count: 1"));
    }

    // -- sealing and streams -------------------------------------------------------------

    #[tokio::test]
    async fn sealed_frames_open_on_the_hub_side_and_stay_in_order() {
        let (shared, frames, mut hub_side) = test_session();
        let mut _receivers = Vec::new();
        for expected_id in 1..=3u32 {
            let (tx, rx) = mpsc::channel::<TunnelMessage>(1);
            _receivers.push(rx);
            let id = shared
                .open_request(tx, wire::HttpRequestHead::new("GET", "/x", Vec::new(), b""))
                .await
                .expect("seals");
            assert_eq!(id, expected_id);
        }
        let emitted = wait_for_frames(&frames, 3).await;
        assert_eq!(emitted.len(), 3);
        for (index, frame) in emitted.iter().enumerate() {
            match hub_side.open_message(frame).expect("opens") {
                TunnelMessage::HttpRequest { stream_id, .. } => {
                    assert_eq!(stream_id as usize, index + 1)
                }
                other => panic!("unexpected message {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_response_streams_its_body_and_ends_cleanly() {
        let (shared, _frames, _hub_side) = test_session();
        let mut response = response_with(
            shared,
            vec![
                TunnelMessage::HttpResponseBody {
                    stream_id: 1,
                    data: b"one".to_vec(),
                },
                TunnelMessage::HttpResponseBody {
                    stream_id: 1,
                    data: b"two".to_vec(),
                },
                TunnelMessage::HttpResponseEnd { stream_id: 1 },
            ],
        );
        assert_eq!(response.next_chunk().await.unwrap().unwrap(), b"one");
        assert_eq!(response.next_chunk().await.unwrap().unwrap(), b"two");
        assert!(response.next_chunk().await.is_none());
        assert!(response.next_chunk().await.is_none(), "idempotent");
    }

    #[tokio::test]
    async fn a_stream_reset_is_reported_as_an_error() {
        let (shared, _frames, _hub_side) = test_session();
        let mut response = response_with(
            shared,
            vec![TunnelMessage::StreamReset {
                stream_id: 1,
                reason: "local request failed".to_string(),
            }],
        );
        assert!(matches!(
            response.next_chunk().await,
            Some(Err(RelayError::Http(_)))
        ));
    }

    #[tokio::test]
    async fn a_truncated_body_is_an_error_not_a_clean_end() {
        let (shared, _frames, _hub_side) = test_session();
        let mut response = response_with(
            shared,
            vec![TunnelMessage::HttpResponseBody {
                stream_id: 1,
                data: b"partial".to_vec(),
            }],
        );
        assert_eq!(response.next_chunk().await.unwrap().unwrap(), b"partial");
        assert!(matches!(
            response.next_chunk().await,
            Some(Err(RelayError::RelayClosed(_)))
        ));
    }

    #[tokio::test]
    async fn unexpected_response_message_releases_the_slot_before_drop() {
        let (shared, frames, mut hub, inbound_tx) = test_session_with_inbound();
        let mut response = response_with(Arc::clone(&shared), vec![]);
        let (tx, rx) = mpsc::channel(1);
        response.body = rx;
        let id = shared
            .open_request(tx, wire::HttpRequestHead::new("GET", "/x", Vec::new(), b""))
            .await
            .unwrap();
        assert_eq!(id, response.stream_id);
        let sealed = hub
            .seal_message(&TunnelMessage::HttpResponseHead {
                stream_id: id,
                head: wire::HttpResponseHead {
                    status: 200,
                    headers: vec![],
                },
            })
            .unwrap();
        inbound_tx
            .send(wire::RelayToClient::Frame { frame: sealed }.encode())
            .unwrap();
        assert!(matches!(
            response.next_chunk().await,
            Some(Err(RelayError::InvalidMessage(_)))
        ));
        let emitted = wait_for_frames(&frames, 2).await;
        assert_eq!(shared.snapshot().open_streams, 0);
        assert!(response.next_chunk().await.is_none());
        drop(response);
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(sealed_frames(&frames).len(), 2);
        assert!(matches!(
            hub.open_message(&emitted[0]).unwrap(),
            TunnelMessage::HttpRequest { stream_id: 1, .. }
        ));
        assert!(matches!(
            hub.open_message(&emitted[1]).unwrap(),
            TunnelMessage::StreamReset { stream_id: 1, .. }
        ));
    }

    #[tokio::test]
    async fn collect_body_enforces_its_bound() {
        let (shared, _frames, _hub_side) = test_session();
        let response = response_with(
            shared,
            vec![
                TunnelMessage::HttpResponseBody {
                    stream_id: 1,
                    data: vec![0u8; 10],
                },
                TunnelMessage::HttpResponseEnd { stream_id: 1 },
            ],
        );
        assert!(matches!(
            response.collect_body(5).await,
            Err(RelayError::FrameTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn abandoning_a_stream_tells_the_hub() {
        let (shared, frames, mut hub_side) = test_session();
        {
            let response = response_with(
                Arc::clone(&shared),
                vec![TunnelMessage::HttpResponseBody {
                    stream_id: 1,
                    data: b"x".to_vec(),
                }],
            );
            drop(response);
        }
        let emitted = wait_for_frames(&frames, 1).await;
        let last = emitted.last().expect("a reset was queued");
        assert!(matches!(
            hub_side.open_message(last).expect("opens"),
            TunnelMessage::StreamReset { stream_id: 1, .. }
        ));
    }

    #[tokio::test]
    async fn stream_ids_are_bounded_and_recycled() {
        let (shared, _frames, _hub_side) = test_session();
        let max = shared.config.max_streams;
        let mut ids = Vec::new();
        let mut _receivers = Vec::new();
        for _ in 0..max {
            let (tx, rx) = mpsc::channel::<TunnelMessage>(1);
            _receivers.push(rx);
            let head = wire::HttpRequestHead::new("GET", "/x", Vec::new(), b"");
            ids.push(shared.open_request(tx, head).await.expect("registers"));
        }
        assert_eq!(ids.len(), max);
        // The (max_streams + 1)-th registration must fail before any slot is freed.
        let (extra_tx, _extra_rx) = mpsc::channel::<TunnelMessage>(1);
        let extra = shared
            .open_request(
                extra_tx,
                wire::HttpRequestHead::new("GET", "/x", Vec::new(), b""),
            )
            .await;
        assert!(matches!(extra, Err(RelayError::TooManyStreams(limit)) if limit == max));

        // Freeing one lets the next caller in again (FIFO command ordering).
        shared.abandon_stream(ids[0]);
        let (tx, _rx) = mpsc::channel::<TunnelMessage>(1);
        let head = wire::HttpRequestHead::new("GET", "/x", Vec::new(), b"");
        assert!(shared.open_request(tx, head).await.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_open_requests_never_exceed_max_streams() {
        let (shared, _frames, _hub_side) = test_session();
        let max = shared.config.max_streams;
        let total = max * 4;
        let barrier = Arc::new(tokio::sync::Barrier::new(total));
        let mut handles = Vec::with_capacity(total);
        for _ in 0..total {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                let (tx, rx) = mpsc::channel::<TunnelMessage>(1);
                let head = wire::HttpRequestHead::new("GET", "/x", Vec::new(), b"");
                barrier.wait().await;
                let res = shared.open_request(tx, head).await;
                (res, rx)
            }));
        }
        let mut ok = 0usize;
        let mut rejected = 0usize;
        let mut _keep_rx = Vec::new();
        for handle in handles {
            let (res, rx) = handle.await.expect("join");
            match res {
                Ok(_) => {
                    ok += 1;
                    _keep_rx.push(rx);
                }
                Err(RelayError::TooManyStreams(limit)) if limit == max => rejected += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!(ok, max);
        assert_eq!(rejected, total - max);
        assert_eq!(shared.snapshot().open_streams, max);
    }

    #[tokio::test]
    async fn request_racing_with_close_returns_relay_closed_without_waiting_for_timeout() {
        let (mut cfg, channel, _hub_side) = test_handshake();
        cfg.request_timeout = Duration::from_secs(30);
        let (writer_tx, mut writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let release_writer = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::clone(&release_writer);
        let writer = tokio::spawn(async move {
            gate.notified().await;
        });
        let tunnel = spawn_test_tunnel(
            cfg,
            channel,
            writer_tx,
            writer,
            futures_util::stream::pending(),
        );

        let req_tunnel = Arc::clone(&tunnel);
        let req_task = tokio::spawn(async move { req_tunnel.request(request()).await });

        // Wait until the request is actually sealed, registered, and parked awaiting its response
        // head before closing, so shutdown genuinely crosses an in-flight request.
        let sealed = tokio::time::timeout(Duration::from_millis(500), writer_rx.recv())
            .await
            .expect("request frame must be sealed before close")
            .expect("writer queue open");
        assert!(!sealed.is_empty());
        assert_eq!(tunnel.open_stream_count(), 1);
        tokio::task::yield_now().await;
        assert!(
            !req_task.is_finished(),
            "request must be in flight awaiting the response head"
        );

        tunnel.shared.close(RelayError::RelayClosed("closing".to_string()));

        // Even while the writer task is still alive and holding the queue open, the request must
        // fail immediately with RelayClosed rather than waiting for the 30s request_timeout.
        let res = tokio::time::timeout(Duration::from_millis(500), req_task)
            .await
            .expect("request must not hang until request_timeout")
            .expect("join");
        assert!(matches!(res, Err(RelayError::RelayClosed(_))), "got {res:?}");
        assert!(tunnel.is_closed());
        assert_eq!(tunnel.open_stream_count(), 0);

        let late = tokio::time::timeout(Duration::from_millis(500), tunnel.request(request()))
            .await
            .expect("post-close request returns promptly");
        assert!(matches!(late, Err(RelayError::RelayClosed(_))));

        release_writer.notify_one();
        tunnel.shutdown().await;
    }

    #[tokio::test]
    async fn request_queue_is_bounded_and_cannot_starve_inbound_or_writer_exit() {
        // Part 1: request queue capacity is capped at `max_streams` and rejects excess requests
        // immediately without buffering their bodies; ready inbound responses run ahead of queued
        // request submissions.
        let (mut cfg, channel, mut hub_side) = test_handshake();
        cfg.max_streams = 2;
        let (writer_tx, _writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let release_writer = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::clone(&release_writer);
        let writer = tokio::spawn(async move {
            gate.notified().await;
        });
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let read = Box::pin(futures_util::stream::unfold(
            inbound_rx,
            |mut rx| async move {
                let bytes = rx.recv().await?;
                Some((Ok(Message::binary(bytes)), rx))
            },
        ));
        let tunnel = spawn_test_tunnel(cfg, channel, writer_tx, writer, read);
        assert_eq!(tunnel.shared.req_tx.max_capacity(), 2);

        let (tx1, mut rx1) = mpsc::channel::<TunnelMessage>(1);
        let id1 = tunnel
            .shared
            .open_request(tx1, wire::HttpRequestHead::new("GET", "/1", Vec::new(), b""))
            .await
            .expect("opens stream 1");
        assert_eq!(tunnel.open_stream_count(), 1);

        // Without yielding to `SessionTask`, fill `req_tx` to capacity and queue a terminal
        // response for stream 1. If `req_rx` ran ahead of `read.next()`, the second queued
        // request would fail with `TooManyStreams(2)`.
        let (tx_a, _rx_a) = mpsc::channel::<TunnelMessage>(1);
        let (reply_a_tx, reply_a_rx) = oneshot::channel();
        tunnel
            .shared
            .req_tx
            .try_send(OpenRequest {
                sender: tx_a,
                head: wire::HttpRequestHead::new("GET", "/a", Vec::new(), b""),
                reply: reply_a_tx,
            })
            .expect("slot 1");
        let (tx_b, _rx_b) = mpsc::channel::<TunnelMessage>(1);
        let (reply_b_tx, reply_b_rx) = oneshot::channel();
        tunnel
            .shared
            .req_tx
            .try_send(OpenRequest {
                sender: tx_b,
                head: wire::HttpRequestHead::new("GET", "/b", Vec::new(), b""),
                reply: reply_b_tx,
            })
            .expect("slot 2");
        assert_eq!(tunnel.shared.req_tx.capacity(), 0);

        // A third submission while the bounded queue is full fails immediately with TooManyStreams.
        let (tx_extra, _rx_extra) = mpsc::channel::<TunnelMessage>(1);
        let extra = tunnel
            .shared
            .open_request(
                tx_extra,
                wire::HttpRequestHead::new("POST", "/overflow", Vec::new(), b"body"),
            )
            .await;
        assert!(matches!(extra, Err(RelayError::TooManyStreams(2))));

        let end1 = hub_side
            .seal_message(&TunnelMessage::HttpResponseEnd { stream_id: id1 })
            .expect("seal");
        inbound_tx
            .send(wire::RelayToClient::Frame { frame: end1 }.encode())
            .expect("queue inbound");

        assert!(matches!(
            rx1.recv().await,
            Some(TunnelMessage::HttpResponseEnd { stream_id }) if stream_id == id1
        ));
        assert!(reply_a_rx.await.expect("reply a").is_ok());
        assert!(
            reply_b_rx.await.expect("reply b").is_ok(),
            "inbound response must free stream 1 before queued requests are drained"
        );
        release_writer.notify_one();
        tunnel.shutdown().await;

        // Part 2: an already-finished writer is observed before a queued `OpenRequest` is sealed.
        let (mut cfg2, channel2, _hub2) = test_handshake();
        cfg2.max_streams = 2;
        let (writer_tx2, mut writer_rx2) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let exited_writer = tokio::spawn(async {});
        tokio::task::yield_now().await;
        assert!(exited_writer.is_finished());

        let tunnel2 = spawn_test_tunnel(
            cfg2,
            channel2,
            writer_tx2,
            exited_writer,
            futures_util::stream::pending(),
        );
        let (tx_q, _rx_q) = mpsc::channel::<TunnelMessage>(1);
        let (reply_q_tx, reply_q_rx) = oneshot::channel();
        tunnel2
            .shared
            .req_tx
            .try_send(OpenRequest {
                sender: tx_q,
                head: wire::HttpRequestHead::new("GET", "/q", Vec::new(), b""),
                reply: reply_q_tx,
            })
            .expect("queued before first poll");

        assert!(
            reply_q_rx.await.is_err(),
            "writer completion must close the tunnel before processing queued requests"
        );
        assert!(
            writer_rx2.try_recv().is_err(),
            "queued request must not be sealed after writer exit"
        );
        assert!(tunnel2.is_closed());
    }

    #[tokio::test]
    async fn inbound_stream_overflow_is_handled_by_shell_and_drops_stream() {
        let (shared, _frames, mut hub, inbound_tx) = test_session_with_inbound();
        let (tx, mut rx) = mpsc::channel::<TunnelMessage>(1);
        let id = shared
            .open_request(tx, wire::HttpRequestHead::new("GET", "/x", Vec::new(), b""))
            .await
            .expect("opens");
        for byte in [b"a".as_slice(), b"b".as_slice()] {
            let sealed = hub
                .seal_message(&TunnelMessage::HttpResponseBody {
                    stream_id: id,
                    data: byte.to_vec(),
                })
                .expect("seal");
            inbound_tx
                .send(wire::RelayToClient::Frame { frame: sealed }.encode())
                .expect("send");
        }
        let mut snap = shared.snapshot_rx.clone();
        tokio::time::timeout(
            Duration::from_millis(500),
            snap.wait_for(|s| s.dropped_stream_frames == 1),
        )
        .await
        .expect("shell reports stream overflow")
        .expect("snapshot open");
        assert_eq!(shared.snapshot().open_streams, 0);
        assert!(matches!(
            rx.recv().await,
            Some(TunnelMessage::HttpResponseBody { data, .. }) if data == b"a"
        ));
        assert!(rx.recv().await.is_none(), "overflowed stream sender dropped");
    }

    #[tokio::test]
    async fn sustained_ready_inbound_traffic_does_not_starve_requests_and_timeout_covers_admission()
    {
        // Part 1: continuously ready sealed inbound frames must not starve request admission or
        // shutdown, and inbound frames must continue to make progress alongside requests.
        let (mut cfg, channel, mut hub_side) = test_handshake();
        cfg.max_streams = 8;
        let (writer_tx, _writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let release_writer = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::clone(&release_writer);
        let writer = tokio::spawn(async move {
            gate.notified().await;
        });
        let read = futures_util::stream::repeat_with(move || {
            let frame = hub_side
                .seal_message(&TunnelMessage::HttpResponseEnd { stream_id: 999_999 })
                .expect("seal");
            Ok(Message::binary(
                wire::RelayToClient::Frame { frame }.encode(),
            ))
        });
        let tunnel = spawn_test_tunnel(cfg, channel, writer_tx, writer, read);
        for i in 0..4 {
            let (tx, _rx) = mpsc::channel::<TunnelMessage>(1);
            let res = tokio::time::timeout(
                Duration::from_secs(2),
                tunnel.shared.open_request(
                    tx,
                    wire::HttpRequestHead::new("GET", format!("/req-{i}"), Vec::new(), b""),
                ),
            )
            .await
            .expect("sustained ready inbound frames must not starve request admission");
            assert!(res.is_ok(), "request {i} failed: {res:?}");
        }
        assert!(
            tunnel.unknown_stream_frame_count() >= 4,
            "inbound frames must also make progress while requests are admitted"
        );
        release_writer.notify_one();
        tokio::time::timeout(Duration::from_secs(2), tunnel.shutdown())
            .await
            .expect("sustained ready inbound frames must not starve shutdown");

        // Part 2: continuously ready control-ignored Ping frames must also yield turns to requests.
        let (mut ping_cfg, ping_channel, _ping_hub) = test_handshake();
        ping_cfg.max_streams = 4;
        let (ping_writer_tx, _ping_writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let release_ping_writer = Arc::new(tokio::sync::Notify::new());
        let ping_gate = Arc::clone(&release_ping_writer);
        let ping_writer = tokio::spawn(async move {
            ping_gate.notified().await;
        });
        let pings = futures_util::stream::repeat_with(|| Ok(Message::Ping(Vec::new().into())));
        let ping_tunnel =
            spawn_test_tunnel(ping_cfg, ping_channel, ping_writer_tx, ping_writer, pings);
        for i in 0..2 {
            let (tx, _rx) = mpsc::channel::<TunnelMessage>(1);
            let res = tokio::time::timeout(
                Duration::from_secs(2),
                ping_tunnel.shared.open_request(
                    tx,
                    wire::HttpRequestHead::new("GET", format!("/ping-{i}"), Vec::new(), b""),
                ),
            )
            .await
            .expect("sustained ready pings must not starve request admission");
            assert!(res.is_ok(), "ping-flood request {i} failed: {res:?}");
        }
        release_ping_writer.notify_one();
        tokio::time::timeout(Duration::from_secs(2), ping_tunnel.shutdown())
            .await
            .expect("sustained ready pings must not starve shutdown");

        // Part 3: `request_timeout` bounds request admission when `req_rx` is not drained.
        let (mut stall_cfg, stall_channel, _stall_hub) = test_handshake();
        stall_cfg.request_timeout = Duration::from_millis(40);
        let (req_tx, mut req_rx) = mpsc::channel(2);
        let (ctrl_tx, _ctrl_rx) = mpsc::unbounded_channel();
        let (_done_tx, done_rx) = watch::channel(false);
        let core = TunnelCore::new(stall_channel, stall_cfg.max_streams);
        let (_snapshot_tx, snapshot_rx) = watch::channel(core.snapshot());
        let stalled = ClientTunnel {
            shared: Arc::new(Shared {
                config: stall_cfg,
                req_tx,
                ctrl_tx,
                snapshot_rx,
            }),
            done_rx,
        };
        let req = TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/stalled".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let err = tokio::time::timeout(Duration::from_secs(1), stalled.request(req))
            .await
            .expect("request_timeout must fire while waiting for admission")
            .expect_err("stalled admission must fail");
        assert!(matches!(err, RelayError::Timeout(_)), "got {err:?}");
        let queued = req_rx.try_recv().expect("request was enqueued");
        assert!(
            queued.reply.is_closed(),
            "timed-out caller must drop reply_rx so SessionTask skips sealing"
        );
    }

    #[tokio::test]
    async fn admission_timeout_racing_successful_reply_abandons_stream() {
        let (mut cfg, channel, _hub_side) = test_handshake();
        cfg.max_streams = 1;
        cfg.request_timeout = Duration::from_millis(40);
        let (writer_tx, _writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (req_tx, req_rx) = mpsc::channel(cfg.max_streams.max(1));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (done_tx, done_rx) = watch::channel(false);
        let core = TunnelCore::new(channel, cfg.max_streams);
        let (snapshot_tx, snapshot_rx) = watch::channel(core.snapshot());
        let mut task = SessionTask {
            core,
            streams: HashMap::new(),
            req_rx,
            ctrl_rx,
            writer_tx,
            shutdown_tx,
            snapshot_tx,
            done_tx,
            writer: tokio::spawn(async {}),
        };
        let tunnel = ClientTunnel {
            shared: Arc::new(Shared {
                config: cfg,
                req_tx,
                ctrl_tx,
                snapshot_rx,
            }),
            done_rx,
        };

        let drain_abandon = |task: &mut SessionTask| {
            let stream_id = match task.ctrl_rx.try_recv().expect("abandon command sent") {
                ControlCommand::AbandonStream { stream_id } => stream_id,
                ControlCommand::Close(_) => panic!("expected AbandonStream, got Close"),
            };
            assert!(task.ctrl_rx.try_recv().is_err(), "expected a single abandon");
            let effects = task.core.step(TunnelEvent::AbandonStream { stream_id });
            let _ = task.apply_effects(effects);
            assert_eq!(task.core.snapshot().open_streams, 0);
            assert!(task.streams.is_empty());
        };

        // Part 1: `open_request` polls pending, `SessionTask` delivers `Ok(stream_id)`, and an
        // already-expired deadline wins before `open_request` is polled again.
        let past = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let (tx, _rx) = mpsc::channel::<TunnelMessage>(1);
        let head = wire::HttpRequestHead::new("GET", "/race", Vec::new(), b"");
        let mut open = Box::pin(tunnel.shared.open_request(tx, head));
        let mut admitted = false;
        let task_ref = &mut task;
        let timed = timeout_until(
            Some(past),
            std::future::poll_fn(move |cx| {
                let poll = std::future::Future::poll(open.as_mut(), cx);
                if poll.is_pending() && !admitted {
                    admitted = true;
                    let queued = task_ref.req_rx.try_recv().expect("request was enqueued");
                    task_ref.handle_open_request(queued);
                }
                poll
            }),
        )
        .await;
        assert!(timed.is_err(), "expired deadline must win the race");
        assert_eq!(
            task.core.snapshot().open_streams,
            1,
            "session must have admitted the stream before the timer dropped the caller"
        );
        drain_abandon(&mut task);

        // Part 2: dropping `ClientTunnel::request` after `reply.send` succeeded also abandons the
        // stream, and proves the `max_streams = 1` slot from Part 1 was freed.
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        {
            let fut = tunnel.request(TunnelHttpRequest {
                method: "GET".to_string(),
                uri: "/race-drop".to_string(),
                headers: Vec::new(),
                body: Vec::new(),
            });
            tokio::pin!(fut);
            assert!(std::future::Future::poll(fut.as_mut(), &mut cx).is_pending());
            let queued = task.req_rx.try_recv().expect("request was enqueued");
            task.handle_open_request(queued);
            assert_eq!(task.core.snapshot().open_streams, 1);
        }
        drain_abandon(&mut task);

        // Part 3: when `reply.send` succeeds and `request_timeout` expires before the next poll of
        // `ClientTunnel::request`, awaiting it returns `Timeout` and abandons the stream.
        let fut = tunnel.request(TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/race-expire".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        });
        tokio::pin!(fut);
        assert!(std::future::Future::poll(fut.as_mut(), &mut cx).is_pending());
        let queued = task.req_rx.try_recv().expect("request was enqueued");
        task.handle_open_request(queued);
        assert_eq!(task.core.snapshot().open_streams, 1);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let err = tokio::time::timeout(Duration::from_secs(1), fut)
            .await
            .expect("expired request must finish promptly")
            .expect_err("expired request must fail");
        assert!(matches!(err, RelayError::Timeout(_)), "got {err:?}");
        drain_abandon(&mut task);
    }

    #[tokio::test]
    async fn request_timeout_duration_max_does_not_panic() {
        assert!(
            tokio::time::Instant::now()
                .checked_add(Duration::MAX)
                .is_none(),
            "test expects Duration::MAX to overflow Instant"
        );
        let (mut cfg, channel, _hub_side) = test_handshake();
        cfg.request_timeout = Duration::MAX;
        assert!(cfg.validate().is_ok());

        let (req_tx, mut req_rx) = mpsc::channel(1);
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel();
        let (_done_tx, done_rx) = watch::channel(false);
        let core = TunnelCore::new(channel, cfg.max_streams);
        let (_snapshot_tx, snapshot_rx) = watch::channel(core.snapshot());
        let tunnel = ClientTunnel {
            shared: Arc::new(Shared {
                config: cfg,
                req_tx,
                ctrl_tx,
                snapshot_rx,
            }),
            done_rx,
        };

        let responder = tokio::spawn(async move {
            let open = req_rx.recv().await.expect("request enqueued");
            open.reply.send(Ok(1)).expect("reply delivered");
            tokio::task::yield_now().await;
            open.sender
                .send(TunnelMessage::HttpResponseHead {
                    stream_id: 1,
                    head: wire::HttpResponseHead {
                        status: 204,
                        headers: Vec::new(),
                    },
                })
                .await
                .expect("response head delivered");
        });

        let req = TunnelHttpRequest {
            method: "GET".to_string(),
            uri: "/no-overflow".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let resp = tokio::time::timeout(Duration::from_secs(1), tunnel.request(req))
            .await
            .expect("request completes without hanging")
            .expect("Duration::MAX request_timeout must not panic or fail");
        assert_eq!(resp.status(), 204);
        assert!(
            ctrl_rx.try_recv().is_err(),
            "successful admission must not abandon the stream"
        );
        responder.await.expect("responder");
    }

    #[tokio::test]
    async fn close_publishes_snapshot_before_releasing_stream_senders() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct SnapshotOnWake {
            snapshot_rx: watch::Receiver<TunnelSnapshot>,
            woken: AtomicBool,
            saw_closed: AtomicBool,
            saw_zero_streams: AtomicBool,
        }

        impl std::task::Wake for SnapshotOnWake {
            fn wake(self: Arc<Self>) {
                let snap = *self.snapshot_rx.borrow();
                self.saw_closed.store(snap.closed, Ordering::Release);
                self.saw_zero_streams
                    .store(snap.open_streams == 0, Ordering::Release);
                self.woken.store(true, Ordering::Release);
            }
        }

        let (cfg, channel, _hub_side) = test_handshake();
        let (writer_tx, _writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (_req_tx, req_rx) = mpsc::channel(cfg.max_streams.max(1));
        let (_ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (done_tx, _done_rx) = watch::channel(false);
        let core = TunnelCore::new(channel, cfg.max_streams);
        let (snapshot_tx, snapshot_rx) = watch::channel(core.snapshot());
        let mut task = SessionTask {
            core,
            streams: HashMap::new(),
            req_rx,
            ctrl_rx,
            writer_tx,
            shutdown_tx,
            snapshot_tx,
            done_tx,
            writer: tokio::spawn(async {}),
        };

        let (tx, mut rx) = mpsc::channel::<TunnelMessage>(1);
        let (reply_tx, reply_rx) = oneshot::channel();
        task.handle_open_request(OpenRequest {
            sender: tx,
            head: wire::HttpRequestHead::new("GET", "/x", Vec::new(), b""),
            reply: reply_tx,
        });
        assert!(reply_rx.await.expect("reply").is_ok());

        let observer = Arc::new(SnapshotOnWake {
            snapshot_rx: snapshot_rx.clone(),
            woken: AtomicBool::new(false),
            saw_closed: AtomicBool::new(false),
            saw_zero_streams: AtomicBool::new(false),
        });
        let waker = std::task::Waker::from(Arc::clone(&observer));
        let mut cx = std::task::Context::from_waker(&waker);
        let recv_fut = rx.recv();
        tokio::pin!(recv_fut);
        assert!(std::future::Future::poll(recv_fut.as_mut(), &mut cx).is_pending());

        // Stepping the pure reducer must not drop the sender or wake the caller.
        let effects = task
            .core
            .step(TunnelEvent::Close(RelayError::RelayClosed("bye".to_string())));
        assert!(!observer.woken.load(Ordering::Acquire));
        assert!(!snapshot_rx.borrow().closed);

        // Applying effects must publish the closed snapshot before releasing the sender.
        let _ = task.apply_effects(effects);
        assert!(observer.woken.load(Ordering::Acquire));
        assert!(
            observer.saw_closed.load(Ordering::Acquire),
            "closed snapshot must be visible when the stream receiver is woken"
        );
        assert!(observer.saw_zero_streams.load(Ordering::Acquire));
        assert!(matches!(
            std::future::Future::poll(recv_fut.as_mut(), &mut cx),
            std::task::Poll::Ready(None)
        ));
    }

    #[tokio::test]
    async fn concurrent_shutdown_callers_both_wait_until_writer_exits() {
        let (cfg, channel, _hub_side) = test_handshake();
        let (writer_tx, _writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
        let release_writer = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::clone(&release_writer);
        let writer = tokio::spawn(async move {
            gate.notified().await;
        });
        let tunnel = spawn_test_tunnel(
            cfg,
            channel,
            writer_tx,
            writer,
            futures_util::stream::pending(),
        );

        let t1 = Arc::clone(&tunnel);
        let t2 = Arc::clone(&tunnel);
        let mut s1 = tokio::spawn(async move { t1.shutdown().await });
        let mut s2 = tokio::spawn(async move { t2.shutdown().await });

        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut s1)
                .await
                .is_err(),
            "first shutdown must wait for writer"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut s2)
                .await
                .is_err(),
            "second concurrent shutdown must also wait for writer"
        );

        release_writer.notify_one();
        tokio::time::timeout(Duration::from_millis(500), async {
            s1.await.expect("s1");
            s2.await.expect("s2");
        })
        .await
        .expect("both shutdown callers finish once writer exits");
        assert!(tunnel.is_closed());
    }

    #[tokio::test]
    async fn full_writer_queue_closes_tunnel_and_wakes_open_streams() {
        let (cfg, channel, _hub_side) = test_handshake();
        let (writer_tx, _writer_rx) = mpsc::channel::<Vec<u8>>(1);
        let release_writer = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::clone(&release_writer);
        let writer = tokio::spawn(async move {
            gate.notified().await;
        });
        let tunnel = spawn_test_tunnel(
            cfg,
            channel,
            writer_tx,
            writer,
            futures_util::stream::pending(),
        );

        let (tx1, mut rx1) = mpsc::channel::<TunnelMessage>(1);
        tunnel
            .shared
            .open_request(tx1, wire::HttpRequestHead::new("GET", "/1", Vec::new(), b""))
            .await
            .expect("fills queue");

        let (tx2, _rx2) = mpsc::channel::<TunnelMessage>(1);
        let err = tunnel
            .shared
            .open_request(tx2, wire::HttpRequestHead::new("GET", "/2", Vec::new(), b""))
            .await
            .expect_err("queue is full");
        assert!(matches!(err, RelayError::ResourceExhausted(_)));
        assert!(rx1.recv().await.is_none(), "existing stream sender dropped");
        assert!(tunnel.is_closed());

        release_writer.notify_one();
        tunnel.shutdown().await;
    }

    // -- inbound decoding ----------------------------------------------------------------

    #[test]
    fn a_control_frame_is_never_mistaken_for_an_endpoint_frame() {
        let control = RelayControl::Evicted {
            session_id: wire::SessionId::new(3),
            reason: "revoked".to_string(),
        }
        .encode()
        .expect("encodes");
        match decode_inbound(&control).expect("decodes") {
            Inbound::Control(RelayControl::Evicted { reason, .. }) => assert_eq!(reason, "revoked"),
            _ => panic!("expected an Evicted control frame"),
        }

        // The relay always wraps an endpoint frame in its own envelope, so a raw endpoint frame
        // on the wire is a protocol violation rather than something to forward.
        let endpoint = NoiseHandshakeFrame::message_1(&[0u8; wire::NOISE_MSG1_LEN])
            .expect("frame")
            .encode_frame();
        assert!(decode_inbound(&endpoint).is_err());

        let wrapped = wire::RelayToClient::Frame {
            frame: endpoint.clone(),
        }
        .encode();
        match decode_inbound(&wrapped).expect("decodes") {
            Inbound::Frame(frame) => assert_eq!(frame, endpoint),
            _ => panic!("expected a forwarded endpoint frame"),
        }
    }

    #[test]
    fn an_eviction_becomes_an_evicted_error() {
        let err = control_error(RelayControl::Evicted {
            session_id: wire::SessionId::new(1),
            reason: "revoked".to_string(),
        });
        assert!(matches!(err, RelayError::Evicted(reason) if reason == "revoked"));
    }

    #[test]
    fn a_rejection_becomes_an_admission_ticket_error() {
        let err = control_error(RelayControl::ClientRejected {
            reason: "relay refused the connection".to_string(),
        });
        assert!(matches!(err, RelayError::AdmissionTicket(_)));
    }

    #[test]
    fn decode_inbound_rejects_an_oversized_message() {
        let oversized = vec![0u8; wire::MAX_FRAME_BYTES + 1];
        assert!(matches!(
            decode_inbound(&oversized),
            Err(RelayError::FrameTooLarge { .. })
        ));
    }

    // -- connect -------------------------------------------------------------------------

    #[tokio::test]
    async fn connect_refuses_a_relay_that_never_answers_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            let _ = websocket.next().await;
            tokio::time::sleep(Duration::from_millis(800)).await;
        });

        let hub_key = hub();
        let device_key = device();
        let mut cfg = config(&format!("ws://{addr}"), &hub_key, &device_key);
        cfg.handshake_timeout = Duration::from_millis(300);

        let result = ClientTunnel::connect(cfg).await;
        assert!(
            matches!(
                result,
                Err(RelayError::Timeout(_)) | Err(RelayError::RelayClosed(_))
            ),
            "a relay that never answers admission must not be served"
        );
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn connect_turns_a_rejection_into_an_admission_ticket_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            let _ = websocket.next().await;
            let rejected = RelayControl::ClientRejected {
                reason: "relay refused the connection".to_string(),
            }
            .encode()
            .expect("encodes");
            websocket
                .send(Message::binary(rejected))
                .await
                .expect("send");
            websocket.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let hub_key = hub();
        let device_key = device();
        let cfg = config(&format!("ws://{addr}"), &hub_key, &device_key);
        assert!(matches!(
            ClientTunnel::connect(cfg).await,
            Err(RelayError::AdmissionTicket(_))
        ));
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn connect_refuses_a_hub_key_that_does_not_match_the_pin() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_key = hub();
        let impostor = hub();
        let claimed = impostor.x25519_public_key();
        let hub_id = hub_key.hub_id().to_string();
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(socket).await.unwrap();
            let _ = websocket.next().await;
            let admitted = RelayControl::ClientAdmitted {
                session_id: wire::SessionId::new(1),
                hub_id,
                hub_x25519_pubkey: claimed,
                previous_x25519_pubkey: None,
            }
            .encode()
            .expect("encodes");
            websocket
                .send(Message::binary(admitted))
                .await
                .expect("send");
            websocket.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let device_key = device();
        let cfg = config(&format!("ws://{addr}"), &hub_key, &device_key);
        assert!(matches!(
            ClientTunnel::connect(cfg).await,
            Err(RelayError::IdentityVerification(_))
        ));
        relay.await.unwrap();
    }
}
