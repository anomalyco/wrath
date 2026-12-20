//! Pluggable WebSocket transport trait and real `tokio-tungstenite` client implementation.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream};
use wrath_adapter_sdk::http::{is_cloud_metadata_ip, EgressPolicy};
use wrath_adapter_sdk::wrath_core::EgressRule;

use crate::error::BridgeError;

/// Active text-frame WebSocket connection abstraction.
#[async_trait]
pub trait WsConnection: Send + 'static {
    /// Sends a UTF-8 JSON text frame to the remote Home Assistant server.
    async fn send_text(&mut self, text: String) -> Result<(), BridgeError>;

    /// Awaits the next UTF-8 JSON text frame, returning `Ok(None)` on clean close/EOF.
    async fn recv_text(&mut self) -> Result<Option<String>, BridgeError>;

    /// Initiates a clean WebSocket close handshake.
    async fn close(&mut self) -> Result<(), BridgeError>;
}

/// Pluggable WebSocket dialer trait enabling real `tokio-tungstenite` connections or
/// deterministic in-memory transports for tests.
#[async_trait]
pub trait WsTransport: Send + Sync + 'static {
    /// Opens a fresh WebSocket connection to `url` (e.g. `ws://127.0.0.1:8123/api/websocket`).
    async fn connect(&self, url: &str) -> Result<Box<dyn WsConnection>, BridgeError>;
}

/// Bound on DNS resolution, the TCP connect and the WebSocket handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Real WebSocket transport backed by `tokio-tungstenite`.
///
/// Every dial resolves the host once, checks every resolved address, and opens the socket to
/// exactly those addresses, so a second DNS answer can never swap the target (DNS rebinding).
/// With an egress rule ([`Self::with_egress`]) the addresses must satisfy it: a `LocalOnly`
/// rule keeps them inside its CIDRs and a `HostPattern` rule refuses loopback, private,
/// link-local, CGNAT, ULA, multicast, unspecified and metadata addresses. Without one, only
/// cloud metadata addresses are refused.
#[derive(Debug, Default, Clone)]
pub struct TungsteniteTransport {
    egress: Option<EgressPolicy>,
}

impl TungsteniteTransport {
    /// Creates a new `TungsteniteTransport` with no egress rule.
    pub fn new() -> Self {
        Self { egress: None }
    }

    /// Creates a transport that checks every resolved address against `egress` before dialing.
    pub fn with_egress(egress: EgressRule) -> Self {
        Self {
            egress: Some(EgressPolicy::from_rule(egress)),
        }
    }

    /// Resolves `url`'s host once and returns the checked addresses to dial.
    async fn resolve_checked(&self, url: &str) -> Result<Vec<SocketAddr>, BridgeError> {
        let (host, port) = ws_host_port(url)?;
        let addrs = match &self.egress {
            Some(policy) => policy
                .resolve_checked(&host, port)
                .await
                .map_err(|e| BridgeError::Transport(format!("refusing to connect: {e}")))?,
            None => {
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                    .await
                    .map_err(|e| BridgeError::Transport(format!("DNS lookup failed: {e}")))?
                    .collect();
                if let Some(addr) = addrs.iter().find(|a| is_cloud_metadata_ip(a.ip())) {
                    return Err(BridgeError::Transport(format!(
                        "refusing to connect: metadata address {}",
                        addr.ip()
                    )));
                }
                addrs
            }
        };
        if addrs.is_empty() {
            return Err(BridgeError::Transport(
                "DNS lookup returned no addresses".to_string(),
            ));
        }
        Ok(addrs)
    }
}

/// Splits a `ws://` or `wss://` URL into its bare host and port (80 or 443 by default).
fn ws_host_port(url: &str) -> Result<(String, u16), BridgeError> {
    let (default_port, rest) = if let Some(rest) = url.strip_prefix("wss://") {
        (443, rest)
    } else if let Some(rest) = url.strip_prefix("ws://") {
        (80, rest)
    } else {
        return Err(BridgeError::Config(
            "ws_url must use 'ws://' or 'wss://' scheme".to_string(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default().trim();
    if authority.is_empty() || authority.contains('@') {
        return Err(BridgeError::Config(
            "ws_url must name a host and carry no userinfo".to_string(),
        ));
    }
    let parse_port = |text: &str| {
        text.parse::<u16>()
            .map_err(|_| BridgeError::Config(format!("invalid port '{text}' in ws_url")))
    };
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (host, tail) = after
            .split_once(']')
            .ok_or_else(|| BridgeError::Config("malformed IPv6 authority in ws_url".to_string()))?;
        let port = match tail.strip_prefix(':') {
            Some(port) => parse_port(port)?,
            None if tail.is_empty() => default_port,
            None => {
                return Err(BridgeError::Config(
                    "malformed port suffix in ws_url".to_string(),
                ))
            }
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, parse_port(port)?)
    } else {
        (authority, default_port)
    };
    if host.is_empty() {
        return Err(BridgeError::Config("empty host in ws_url".to_string()));
    }
    Ok((host.to_string(), port))
}

/// The cached `wss://` client configuration: `ring` for crypto, `webpki-roots` for trust.
///
/// The provider is injected explicitly rather than going through `ClientConfig::builder()`,
/// which reads the *process-global* default provider and panics when the embedding host never
/// installed one (or installed a different one). Pinning `ring` here keeps this crate
/// self-contained, so a `ha-bridge`-only binary always compiles and connects on its own.
fn tls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports the default TLS 1.2/1.3 versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

        Arc::new(config)
    }))
}

struct TungsteniteConnection {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

#[async_trait]
impl WsConnection for TungsteniteConnection {
    async fn send_text(&mut self, text: String) -> Result<(), BridgeError> {
        self.stream
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| BridgeError::Transport(e.to_string()))
    }

    async fn recv_text(&mut self) -> Result<Option<String>, BridgeError> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(text))) => return Ok(Some(text.to_string())),
                Some(Ok(Message::Ping(payload))) => {
                    let _ = self.stream.send(Message::Pong(payload)).await;
                }
                Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => continue,
                Some(Ok(Message::Binary(bytes))) => {
                    let text = String::from_utf8(bytes.to_vec())
                        .map_err(|e| BridgeError::Protocol(format!("non-utf8 binary frame: {e}")))?;
                    return Ok(Some(text));
                }
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(err)) => return Err(BridgeError::Transport(err.to_string())),
            }
        }
    }

    async fn close(&mut self) -> Result<(), BridgeError> {
        let _ = self.stream.close(None).await;
        Ok(())
    }
}

#[async_trait]
impl WsTransport for TungsteniteTransport {
    async fn connect(&self, url: &str) -> Result<Box<dyn WsConnection>, BridgeError> {
        // Resolve once and check every address before any socket is opened.
        let addrs = tokio::time::timeout(CONNECT_TIMEOUT, self.resolve_checked(url))
            .await
            .map_err(|_| BridgeError::Transport(format!("resolving {url} timed out")))??;
        // Dial only the checked addresses; the URL still carries the hostname for TLS and Host.
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addrs[..]))
            .await
            .map_err(|_| BridgeError::Transport(format!("connecting to {url} timed out")))?
            .map_err(|e| BridgeError::Transport(format!("failed to connect to {url}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let connector = if url.starts_with("wss://") {
            Connector::Rustls(tls_client_config())
        } else {
            Connector::Plain
        };
        let handshake = client_async_tls_with_config(url, tcp, None, Some(connector));
        let (stream, _response) = tokio::time::timeout(CONNECT_TIMEOUT, handshake)
            .await
            .map_err(|_| BridgeError::Transport(format!("handshake with {url} timed out")))?
            .map_err(|e| BridgeError::Transport(format!("failed to connect to {url}: {e}")))?;
        Ok(Box::new(TungsteniteConnection { stream }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_urls_split_into_host_and_port() {
        assert_eq!(
            ws_host_port("ws://127.0.0.1:8123/api/websocket").unwrap(),
            ("127.0.0.1".to_string(), 8123)
        );
        assert_eq!(
            ws_host_port("wss://ha.example.com/api/websocket").unwrap(),
            ("ha.example.com".to_string(), 443)
        );
        assert_eq!(
            ws_host_port("ws://[::1]:8123/api/websocket").unwrap(),
            ("::1".to_string(), 8123)
        );
        assert_eq!(ws_host_port("ws://[::1]").unwrap(), ("::1".to_string(), 80));
        assert!(ws_host_port("http://ha.example.com/").is_err());
        assert!(ws_host_port("wss://user:pass@ha.example.com/").is_err());
        assert!(ws_host_port("wss://ha.example.com:notaport/").is_err());
    }

    #[tokio::test]
    async fn internet_egress_refuses_loopback_and_metadata_before_dialing() {
        let internet = TungsteniteTransport::with_egress(EgressRule::HostPattern {
            hosts: vec!["127.0.0.1".to_string(), "169.254.169.254".to_string()],
        });
        for url in [
            "wss://127.0.0.1:8123/api/websocket",
            "wss://169.254.169.254/api/websocket",
            "wss://[::ffff:127.0.0.1]/api/websocket",
        ] {
            assert!(internet.connect(url).await.is_err(), "{url} must be refused");
        }
    }

    #[tokio::test]
    async fn local_egress_refuses_addresses_outside_its_cidrs() {
        let local = TungsteniteTransport::with_egress(EgressRule::LocalOnly {
            cidrs: vec!["192.168.0.0/16".to_string()],
        });
        let err = local
            .resolve_checked("ws://127.0.0.1:8123/api/websocket")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("refusing to connect"), "{err}");

        let loopback = TungsteniteTransport::with_egress(EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.0/8".to_string()],
        });
        let addrs = loopback
            .resolve_checked("ws://127.0.0.1:8123/api/websocket")
            .await
            .unwrap();
        assert_eq!(addrs, vec!["127.0.0.1:8123".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn ring_tls_config_builds_without_a_process_global_provider() {
        let config = tls_client_config();

        // The provider is the explicitly supplied `ring` one, not whatever the process default
        // happens to be: this is what lets the bridge compile and connect standalone.
        let expected: Vec<u16> = rustls::crypto::ring::default_provider()
            .cipher_suites
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .collect();
        let actual: Vec<u16> = config
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|suite| u16::from(suite.suite()))
            .collect();
        assert!(!expected.is_empty(), "the ring provider must offer suites");
        assert_eq!(actual, expected);

        // Cached behind a `OnceLock`, so reconnecting never rebuilds it.
        assert!(std::sync::Arc::ptr_eq(&config, &tls_client_config()));
    }
}
