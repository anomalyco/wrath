//! Deterministic mock Home Assistant WebSocket server for integration tests.
//!
//! Binds a real local TCP socket (`127.0.0.1:0`) using `tokio-tungstenite` so tests exercise
//! real WebSocket framing, auth handshakes, config/registry sync, live `state_changed` streaming,
//! keepalive `ping`/`pong`, `call_service` correlation, server-side errors, and forced disconnects.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use parking_lot::RwLock;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

use crate::protocol::{
    HaApiError, HaAreaRecord, HaClientMessage, HaDeviceItem, HaEventEnvelope, HaRegistryItem,
    HaServerMessage, HaStateChangedData, HaStateObject,
};

/// Recorded `call_service` command observed by [`MockHaServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedServiceCall {
    pub id: u64,
    pub domain: String,
    pub service: String,
    pub target_ha_id: Option<String>,
    pub service_data: Option<Value>,
}

#[derive(Debug, Default)]
struct MockState {
    expected_token: String,
    ha_version: String,
    temperature_unit: String,
    areas: Vec<HaAreaRecord>,
    devices: Vec<HaDeviceItem>,
    registry: Vec<HaRegistryItem>,
    states: Vec<HaStateObject>,
    service_calls: Vec<RecordedServiceCall>,
    service_errors: HashMap<(String, String), HaApiError>,
    rename_before_states: Option<(String, HaStateObject)>,
}

/// One live event broadcast to subscribers, in order.
#[derive(Clone)]
enum MockEvent {
    State(Box<HaStateChangedData>),
    Registry(Value),
}

#[derive(Default)]
struct MockSubscriptions {
    states: Option<u64>,
    registry: Option<u64>,
}

impl MockState {
    fn put(&mut self, new_state: HaStateObject) -> MockEvent {
        let old_state = match self.states.iter_mut().find(|s| s.ha_id == new_state.ha_id) {
            Some(existing) => Some(std::mem::replace(existing, new_state.clone())),
            None => {
                self.states.push(new_state.clone());
                None
            }
        };
        MockEvent::State(Box::new(HaStateChangedData {
            ha_id: new_state.ha_id.clone(),
            old_state,
            new_state: Some(new_state),
        }))
    }

    fn remove(&mut self, ha_id: &str) -> Option<MockEvent> {
        let index = self.states.iter().position(|s| s.ha_id == ha_id)?;
        Some(MockEvent::State(Box::new(HaStateChangedData {
            ha_id: ha_id.to_owned(),
            old_state: Some(self.states.remove(index)),
            new_state: None,
        })))
    }

    fn rename(&mut self, old_ha_id: &str, new_state: HaStateObject) -> Vec<MockEvent> {
        for item in &mut self.registry {
            if item.ha_id == old_ha_id {
                item.ha_id = new_state.ha_id.clone();
            }
        }
        let mut events = vec![MockEvent::Registry(json!({
            "action": "update",
            "entity_id": new_state.ha_id,
            "old_entity_id": old_ha_id,
            "changes": { "entity_id": old_ha_id },
        }))];
        events.extend(self.remove(old_ha_id));
        events.push(self.put(new_state));
        events
    }
}

impl MockSubscriptions {
    fn frame(&self, event: MockEvent) -> Option<HaServerMessage> {
        let (id, event_type, data) = match event {
            MockEvent::State(changed) => {
                let data = serde_json::to_value(&changed).unwrap_or(Value::Null);
                (self.states?, "state_changed", data)
            }
            MockEvent::Registry(data) => (self.registry?, "entity_registry_updated", data),
        };
        Some(HaServerMessage::Event {
            id,
            event: HaEventEnvelope {
                event_type: event_type.to_string(),
                data,
                time_fired: Some(chrono::Utc::now().to_rfc3339()),
                origin: Some("LOCAL".to_string()),
                context: None,
            },
        })
    }
}

/// Controllable handle to a running [`MockHaServer`].
#[derive(Clone)]
pub struct MockHaServer {
    addr: SocketAddr,
    state: Arc<RwLock<MockState>>,
    connections: Arc<AtomicUsize>,
    pings_received: Arc<AtomicUsize>,
    ignore_pings: Arc<AtomicBool>,
    event_tx: broadcast::Sender<MockEvent>,
    drop_tx: broadcast::Sender<()>,
    shutdown_tx: watch::Sender<bool>,
}

impl MockHaServer {
    /// Starts a deterministic mock Home Assistant WebSocket server on `127.0.0.1:0`.
    pub async fn start(expected_token: impl Into<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral localhost port");
        let addr = listener.local_addr().expect("local_addr");

        let state = Arc::new(RwLock::new(MockState {
            expected_token: expected_token.into(),
            ha_version: "2026.12.0-mock".to_string(),
            temperature_unit: "°C".to_string(),
            ..Default::default()
        }));
        let connections = Arc::new(AtomicUsize::new(0));
        let pings_received = Arc::new(AtomicUsize::new(0));
        let ignore_pings = Arc::new(AtomicBool::new(false));
        let (event_tx, _) = broadcast::channel(128);
        let (drop_tx, _) = broadcast::channel(16);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task_state = Arc::clone(&state);
        let task_connections = Arc::clone(&connections);
        let task_pings = Arc::clone(&pings_received);
        let task_ignore_pings = Arc::clone(&ignore_pings);
        let task_event_tx = event_tx.clone();
        let task_drop_tx = drop_tx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let conn_state = Arc::clone(&task_state);
                        let conn_counter = Arc::clone(&task_connections);
                        let conn_pings = Arc::clone(&task_pings);
                        let conn_ignore_pings = Arc::clone(&task_ignore_pings);
                        let ev_rx = task_event_tx.subscribe();
                        let drop_rx = task_drop_tx.subscribe();
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_connection(
                                stream,
                                conn_state,
                                conn_counter,
                                conn_pings,
                                conn_ignore_pings,
                                ev_rx,
                                drop_rx,
                                conn_shutdown,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            connections,
            pings_received,
            ignore_pings,
            event_tx,
            drop_tx,
            shutdown_tx,
        }
    }

    /// Returns the WebSocket URL (`ws://127.0.0.1:<port>/api/websocket`).
    pub fn ws_url(&self) -> String {
        format!("ws://{}/api/websocket", self.addr)
    }

    /// Sets the mock HA instance's `get_config.unit_system.temperature` (e.g. `"°C"` or `"°F"`).
    pub fn set_temperature_unit(&self, unit: impl Into<String>) {
        self.state.write().temperature_unit = unit.into();
    }

    /// Replaces the mock area registry list.
    pub fn set_areas(&self, areas: Vec<HaAreaRecord>) {
        self.state.write().areas = areas;
    }

    /// Replaces the mock device registry list (`config/device_registry/list`).
    pub fn set_devices(&self, devices: Vec<HaDeviceItem>) {
        self.state.write().devices = devices;
    }

    /// Replaces the mock registry list (`config/entity_registry/list`).
    pub fn set_registry(&self, registry: Vec<HaRegistryItem>) {
        self.state.write().registry = registry;
    }

    /// Replaces the mock state snapshot list (`get_states`).
    pub fn set_states(&self, states: Vec<HaStateObject>) {
        self.state.write().states = states;
    }

    /// Configures a deterministic error response for a specific `(domain, service)` call.
    pub fn set_service_error(
        &self,
        domain: impl Into<String>,
        service: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.state.write().service_errors.insert(
            (domain.into(), service.into()),
            HaApiError {
                code: code.into(),
                message: message.into(),
            },
        );
    }

    /// Controls whether the mock server drops `ping` replies (to test keepalive timeout).
    pub fn set_ignore_pings(&self, ignore: bool) {
        self.ignore_pings.store(ignore, Ordering::SeqCst);
    }

    /// Returns the number of WebSocket JSON `ping` frames received so far.
    pub fn ping_count(&self) -> usize {
        self.pings_received.load(Ordering::SeqCst)
    }

    /// Updates the in-memory state table and broadcasts a live `state_changed` event to
    /// all active WebSocket subscribers.
    pub fn push_state_changed(&self, new_state: HaStateObject) {
        let event = self.state.write().put(new_state);
        let _ = self.event_tx.send(event);
    }

    /// Removes an entity and sends a state change with an explicit null new state.
    pub fn remove_state(&self, ha_id: &str) {
        let event = self.state.write().remove(ha_id);
        if let Some(event) = event {
            let _ = self.event_tx.send(event);
        }
    }

    /// Renames a registered entity the way Home Assistant does: announce the registry
    /// update, remove the old state, then publish `new_state` under the new id.
    pub fn rename_entity(&self, old_ha_id: &str, new_state: HaStateObject) {
        let events = self.state.write().rename(old_ha_id, new_state);
        for event in events {
            let _ = self.event_tx.send(event);
        }
    }

    /// Performs a rename during the next sync, after the registry was read and just before
    /// the state snapshot is, so the client receives its events ahead of that snapshot.
    pub fn rename_entity_before_next_states(&self, old_ha_id: &str, new_state: HaStateObject) {
        self.state.write().rename_before_states = Some((old_ha_id.to_owned(), new_state));
    }

    /// Returns all `call_service` commands recorded so far.
    pub fn recorded_service_calls(&self) -> Vec<RecordedServiceCall> {
        self.state.read().service_calls.clone()
    }

    /// Returns the total number of WebSocket client connections accepted so far.
    pub fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Force-drops every currently active WebSocket connection (to test reconnect & resync).
    pub fn drop_active_connections(&self) {
        let _ = self.drop_tx.send(());
    }

    /// Stops the mock server and closes all active connections.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.drop_tx.send(());
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    stream: tokio::net::TcpStream,
    state: Arc<RwLock<MockState>>,
    connections: Arc<AtomicUsize>,
    pings_received: Arc<AtomicUsize>,
    ignore_pings: Arc<AtomicBool>,
    mut event_rx: broadcast::Receiver<MockEvent>,
    mut drop_rx: broadcast::Receiver<()>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(mut ws) = accept_async(stream).await else {
        return;
    };
    connections.fetch_add(1, Ordering::SeqCst);

    let version = state.read().ha_version.clone();
    if send_server_msg(
        &mut ws,
        &HaServerMessage::AuthRequired {
            ha_version: Some(version.clone()),
        },
    )
    .await
    .is_err()
    {
        return;
    }

    // Wait for auth frame.
    let auth_frame = match ws.next().await {
        Some(Ok(Message::Text(text))) => text,
        _ => return,
    };
    let Ok(HaClientMessage::Auth { access_token }) =
        serde_json::from_str::<HaClientMessage>(&auth_frame)
    else {
        let _ = send_server_msg(
            &mut ws,
            &HaServerMessage::AuthInvalid {
                message: "expected auth frame".to_string(),
            },
        )
        .await;
        return;
    };

    let expected = state.read().expected_token.clone();
    if access_token != expected {
        let _ = send_server_msg(
            &mut ws,
            &HaServerMessage::AuthInvalid {
                message: "invalid access token".to_string(),
            },
        )
        .await;
        let _ = ws.close(None).await;
        return;
    }

    if send_server_msg(
        &mut ws,
        &HaServerMessage::AuthOk {
            ha_version: Some(version),
        },
    )
    .await
    .is_err()
    {
        return;
    }

    let mut subscriptions = MockSubscriptions::default();

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = ws.close(None).await;
                    break;
                }
            }
            _ = drop_rx.recv() => {
                let _ = ws.close(None).await;
                break;
            }
            ev = event_rx.recv() => {
                if let Some(frame) = ev.ok().and_then(|event| subscriptions.frame(event)) {
                    if send_server_msg(&mut ws, &frame).await.is_err() {
                        break;
                    }
                }
            }
            incoming = ws.next() => {
                let Some(Ok(msg)) = incoming else {
                    break;
                };
                match msg {
                    Message::Text(text) => {
                        let Ok(client_msg) = serde_json::from_str::<HaClientMessage>(&text) else {
                            continue;
                        };
                        let mut frames = Vec::new();
                        if matches!(client_msg, HaClientMessage::GetStates { .. }) {
                            let mut guard = state.write();
                            if let Some((old, new_state)) = guard.rename_before_states.take() {
                                let events = guard.rename(&old, new_state);
                                frames.extend(
                                    events.into_iter().filter_map(|e| subscriptions.frame(e)),
                                );
                            }
                        }
                        frames.extend(process_client_message(
                            client_msg,
                            &state,
                            &pings_received,
                            &ignore_pings,
                            &mut subscriptions,
                        ));
                        let mut failed = false;
                        for frame in &frames {
                            if send_server_msg(&mut ws, frame).await.is_err() {
                                failed = true;
                                break;
                            }
                        }
                        if failed {
                            break;
                        }
                    }
                    Message::Ping(p) => {
                        let _ = ws.send(Message::Pong(p)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }
}

fn process_client_message(
    msg: HaClientMessage,
    state: &Arc<RwLock<MockState>>,
    pings_received: &Arc<AtomicUsize>,
    ignore_pings: &Arc<AtomicBool>,
    subscriptions: &mut MockSubscriptions,
) -> Option<HaServerMessage> {
    match msg {
        HaClientMessage::GetConfig { id } => {
            let temp_unit = state.read().temperature_unit.clone();
            Some(HaServerMessage::Result {
                id,
                success: true,
                result: Some(json!({
                    "unit_system": {
                        "temperature": temp_unit
                    }
                })),
                error: None,
            })
        }
        HaClientMessage::AreaRegistryList { id } => {
            let areas = state.read().areas.clone();
            Some(HaServerMessage::Result {
                id,
                success: true,
                result: Some(serde_json::to_value(areas).unwrap_or(Value::Array(Vec::new()))),
                error: None,
            })
        }
        HaClientMessage::DeviceRegistryList { id } => {
            let devices = state.read().devices.clone();
            Some(HaServerMessage::Result {
                id,
                success: true,
                result: Some(serde_json::to_value(devices).unwrap_or(Value::Array(Vec::new()))),
                error: None,
            })
        }
        HaClientMessage::RegistryList { id } => {
            let reg = state.read().registry.clone();
            Some(HaServerMessage::Result {
                id,
                success: true,
                result: Some(serde_json::to_value(reg).unwrap_or(Value::Array(Vec::new()))),
                error: None,
            })
        }
        HaClientMessage::GetStates { id } => {
            let states = state.read().states.clone();
            Some(HaServerMessage::Result {
                id,
                success: true,
                result: Some(serde_json::to_value(states).unwrap_or(Value::Array(Vec::new()))),
                error: None,
            })
        }
        HaClientMessage::SubscribeEvents { id, event_type } => {
            if event_type.is_none() || event_type.as_deref() == Some("state_changed") {
                subscriptions.states = Some(id);
            } else if event_type.as_deref() == Some("entity_registry_updated") {
                subscriptions.registry = Some(id);
            }
            Some(HaServerMessage::Result {
                id,
                success: true,
                result: Some(Value::Null),
                error: None,
            })
        }
        HaClientMessage::CallService {
            id,
            domain,
            service,
            service_data,
            target,
        } => {
            let target_ha_id = target.map(|t| t.ha_id);
            let configured_error = {
                let mut guard = state.write();
                guard.service_calls.push(RecordedServiceCall {
                    id,
                    domain: domain.clone(),
                    service: service.clone(),
                    target_ha_id: target_ha_id.clone(),
                    service_data: service_data.clone(),
                });
                guard.service_errors.get(&(domain, service)).cloned()
            };
            if let Some(err) = configured_error {
                Some(HaServerMessage::Result {
                    id,
                    success: false,
                    result: None,
                    error: Some(err),
                })
            } else {
                Some(HaServerMessage::Result {
                    id,
                    success: true,
                    result: Some(json!({ "context": { "id": format!("ctx-{id}") } })),
                    error: None,
                })
            }
        }
        HaClientMessage::Ping { id } => {
            pings_received.fetch_add(1, Ordering::SeqCst);
            if ignore_pings.load(Ordering::SeqCst) {
                None
            } else {
                Some(HaServerMessage::Pong { id })
            }
        }
        HaClientMessage::Auth { .. } => None,
    }
}

async fn send_server_msg(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    msg: &HaServerMessage,
) -> Result<(), tokio_tungstenite::tungstenite::Error> {
    let text = serde_json::to_string(msg).expect("serialize mock HA frame");
    ws.send(Message::Text(text.into())).await
}
