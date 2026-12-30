//! Thin tokio async-stream shell driving `wrath_zigbee::{AshLink, CoordinatorEngine}` as a
//! standard [`wrath_core::Adapter`].
//!
//! Accepts any `tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static` byte
//! stream (serial-over-TCP bridges, PTYs, or `tokio::io::duplex` pipes in tests), persists the
//! coordinator's Zigbee network parameters and keys in [`wrath_adapter_vault::VaultStore`] via
//! [`VaultNetworkStore`], enforces `PermitJoinSecs` (`0..=254`, never `255`), and projects ZCL
//! reports/commands through the pure [`NativeProjector`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_sdk::pure::{SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, DeliveryClass, EgressRule,
    Grant, GrantEffect, GrantTarget, Path, PrincipalId, SchemaName, SchemaPattern,
};
use wrath_adapter_sdk::{
    adapter_ack_name, adapter_ack_schema, adapter_error_schema, names, AdapterApp, AdapterRuntime,
    HandlerResponse, RequestContext, SdkError, SdkResult, ThingHandle,
};
use wrath_adapter_vault::VaultStore;
use wrath_zigbee::ash::{AshConfig, AshError, AshLink, AshPayload, AshRole, LinkEvent, LinkState};
use wrath_zigbee::clock::Instant as ZigbeeInstant;
use wrath_zigbee::coordinator::{
    CoordinatorConfig, CoordinatorEngine, CoordinatorError, CoordinatorEvent, DeviceInfo, Phase,
};
use wrath_zigbee::ezsp::{EzspVersion, FrameId};
use wrath_zigbee::ids::{Eui64, PermitJoinSecs};
use wrath_zigbee::zcl::{GlobalCommand, ZclDirection, ZclFrame};

use crate::adapter::{DEFAULT_ADAPTER_NAME, DEFAULT_OWNED_PREFIX};
use crate::codec::{
    assign_display_names, availability_key, capability_key, parse_capability_key,
    DisplayNameRequest, ZigbeeCapability,
};
use crate::native::lifecycle::{DriverEffect, DriverEvent, DriverLifecycle, NegotiatedVersion};
use crate::native::project::{
    device_slug, native_device_name, NativeProjector, NativeZclAction, ProjectedOutput,
};
use crate::native::vault_network::{NetworkSlotName, StoredNetwork, VaultNetworkStore};
use crate::schemas::{
    capability_schema, command_schema_names, emitted_schema_names, identify_request,
    native_zigbee_schemas,
};

/// Prefix roots an adapter must never claim as its owned subtree.
const RESERVED_PREFIXES: &[&str] = &["/system", "/adapters", "/principals", "/agents"];

/// The bus path a schema registration grant targets.
const BUS_PATH: &str = "/system/bus";

/// Default command timeout for EZSP commands and bus request round-trips.
pub const DEFAULT_NATIVE_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout waiting for the Zigbee network to come up.
pub const DEFAULT_NATIVE_NETWORK_UP_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-attempt ZDO interview timeout.
pub const DEFAULT_NATIVE_INTERVIEW_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum devices tracked by the native coordinator.
pub const DEFAULT_NATIVE_MAX_DEVICES: usize = 256;

/// Any bidirectional async byte stream that can carry ASHv2 UART frames.
pub trait NativeByteStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> NativeByteStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// One native Zigbee device declared up front by `Eui64` before the adapter signals readiness.
///
/// Pre-declaring a `SafetyClass::Critical` device (`lock@1` or `cover@1`) mounts its capability
/// things during startup so the host can pin them before the device joins or reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredNativeDevice {
    /// Device IEEE address.
    pub eui64: Eui64,
    /// Capabilities to mount up front.
    pub capabilities: Vec<ZigbeeCapability>,
}

impl DeclaredNativeDevice {
    /// Declares one native Zigbee device with its expected capabilities.
    #[must_use]
    pub fn new(eui64: Eui64, capabilities: impl IntoIterator<Item = ZigbeeCapability>) -> Self {
        Self {
            eui64,
            capabilities: capabilities.into_iter().collect(),
        }
    }
}

/// One thing a declared native device mounts: `(path, emitted_schemas, accepted_schemas)`.
pub type DeclaredNativeThing = (String, Vec<SchemaName>, Vec<SchemaName>);

/// Configuration for [`NativeZigbeeAdapter`].
///
/// `Debug` is safe to print: [`StoredNetwork`] redacts both keys.
#[derive(Debug)]
pub struct NativeZigbeeConfig {
    /// Adapter name, also the last segment of its derived principal (`/adapters/<name>`).
    pub name: String,
    /// Prefix this adapter owns on the Wrath bus (e.g. `/zigbee`).
    pub owned_prefix: String,
    /// Vault secret slot storing the Zigbee network parameters and keys.
    pub network_slot: NetworkSlotName,
    /// Initial network parameters and keys used when the vault does not yet hold a Zigbee network.
    ///
    /// When the vault already holds a persisted Zigbee network, the vault takes precedence and
    /// this field is ignored.
    pub initial_network: Option<StoredNetwork>,
    /// Form a network when the NCP reports `NotJoined`. When `false`, startup fails instead.
    pub form_if_missing: bool,
    /// ASHv2 link parameters (must use [`AshRole::Host`]).
    pub ash_config: AshConfig,
    /// Timeout for EZSP commands and bus request handling.
    pub command_timeout: Duration,
    /// Timeout waiting for `stackStatusHandler(NETWORK_UP)`.
    pub network_up_timeout: Duration,
    /// Timeout for each ZDO interview request.
    pub interview_timeout: Duration,
    /// Attempts per ZDO interview step.
    pub interview_attempts: u8,
    /// Maximum number of devices tracked simultaneously.
    pub max_devices: usize,
    /// Devices mounted before the adapter signals readiness (needed for pinning Critical devices).
    pub declared_devices: Vec<DeclaredNativeDevice>,
}

impl Default for NativeZigbeeConfig {
    fn default() -> Self {
        Self {
            name: DEFAULT_ADAPTER_NAME.to_string(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            network_slot: NetworkSlotName::default_slot(),
            initial_network: None,
            form_if_missing: true,
            ash_config: AshConfig::default(),
            command_timeout: DEFAULT_NATIVE_COMMAND_TIMEOUT,
            network_up_timeout: DEFAULT_NATIVE_NETWORK_UP_TIMEOUT,
            interview_timeout: DEFAULT_NATIVE_INTERVIEW_TIMEOUT,
            interview_attempts: 3,
            max_devices: DEFAULT_NATIVE_MAX_DEVICES,
            declared_devices: Vec::new(),
        }
    }
}

impl NativeZigbeeConfig {
    /// Creates a default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the adapter name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the bus prefix owned by this adapter.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Sets the vault slot name for persisting the Zigbee network.
    #[must_use]
    pub fn with_network_slot(mut self, slot: NetworkSlotName) -> Self {
        self.network_slot = slot;
        self
    }

    /// Sets the initial network parameters and keys used when the vault has no stored network yet.
    #[must_use]
    pub fn with_initial_network(mut self, network: StoredNetwork) -> Self {
        self.initial_network = Some(network);
        self
    }

    /// Sets whether the coordinator may form a network when the NCP reports `NotJoined`.
    #[must_use]
    pub fn with_form_if_missing(mut self, form_if_missing: bool) -> Self {
        self.form_if_missing = form_if_missing;
        self
    }

    /// Sets custom ASHv2 link parameters.
    #[must_use]
    pub fn with_ash_config(mut self, ash_config: AshConfig) -> Self {
        self.ash_config = ash_config;
        self
    }

    /// Sets the command timeout.
    #[must_use]
    pub fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    /// Declares devices to mount before readiness.
    #[must_use]
    pub fn with_declared_devices<I: IntoIterator<Item = DeclaredNativeDevice>>(
        mut self,
        devices: I,
    ) -> Self {
        for dev in devices {
            if !self.declared_devices.iter().any(|d| d.eui64 == dev.eui64) {
                self.declared_devices.push(dev);
            }
        }
        self
    }

    /// Validates every invariant required by the host shell.
    pub fn validate(&self) -> SdkResult<()> {
        let name = self.name.trim();
        if name.is_empty()
            || name == "."
            || name == ".."
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        {
            return Err(SdkError::Protocol(format!(
                "adapter name '{name}' must be a single path segment"
            )));
        }

        let prefix = Path::new(self.owned_prefix.as_str())?;
        if prefix.as_str() == "/" {
            return Err(SdkError::Protocol(
                "owned_prefix must not be the root '/'".to_string(),
            ));
        }
        for reserved in RESERVED_PREFIXES {
            let reserved_path = Path::new(reserved)?;
            if prefix.is_under(&reserved_path) {
                return Err(SdkError::Protocol(format!(
                    "owned_prefix '{prefix}' must not be under reserved prefix '{reserved}'"
                )));
            }
        }

        if self.ash_config.role != AshRole::Host {
            return Err(SdkError::Protocol(
                "native Zigbee coordinator requires AshRole::Host".to_string(),
            ));
        }
        if self.command_timeout.is_zero()
            || self.network_up_timeout.is_zero()
            || self.interview_timeout.is_zero()
        {
            return Err(SdkError::Protocol(
                "timeouts must be greater than zero".to_string(),
            ));
        }
        if self.max_devices == 0 || self.interview_attempts == 0 {
            return Err(SdkError::Protocol(
                "max_devices and interview_attempts must be at least one".to_string(),
            ));
        }

        for device in &self.declared_devices {
            if device.capabilities.is_empty() {
                return Err(SdkError::Protocol(format!(
                    "declared native device {} must declare at least one capability",
                    device.eui64
                )));
            }
        }
        Ok(())
    }

    /// Returns the `(path, emitted, accepted)` triples for all declared native devices.
    pub fn declared_things(&self) -> SdkResult<Vec<DeclaredNativeThing>> {
        self.validate()?;
        let prefix = self.owned_prefix.trim_end_matches('/');
        let mut out = Vec::new();
        for device in &self.declared_devices {
            let slug = device_slug(device.eui64);
            let avail = availability_key(&slug)
                .map_err(|err| SdkError::Protocol(format!("declared key: {err}")))?;
            out.push((
                format!("{prefix}/{avail}"),
                vec![SchemaName::parse(crate::codec::AVAILABILITY_SCHEMA_TAG)
                    .map_err(SdkError::Core)?],
                Vec::new(),
            ));
            for &cap in &device.capabilities {
                let key = capability_key(&slug, cap)
                    .map_err(|err| SdkError::Protocol(format!("declared key: {err}")))?;
                let schema = capability_schema(cap).name;
                let accepted = if cap.is_commandable() {
                    vec![schema.clone()]
                } else {
                    Vec::new()
                };
                out.push((format!("{prefix}/{key}"), vec![schema, names::name()], accepted));
            }
        }
        Ok(out)
    }

    /// The name every declared capability thing is shown by, by key, before the device joins.
    pub fn declared_display_names(&self) -> SdkResult<BTreeMap<ThingKey, String>> {
        self.validate()?;
        let mut requests = Vec::new();
        for device in &self.declared_devices {
            let slug = device_slug(device.eui64);
            let base = native_device_name(&slug);
            let several = device.capabilities.len() > 1;
            for &capability in &device.capabilities {
                let Ok(key) = capability_key(&slug, capability) else {
                    continue;
                };
                requests.push(DisplayNameRequest {
                    key,
                    base: base.clone(),
                    capability,
                    several,
                    short_tag: None,
                    unique_tag: slug.clone(),
                });
            }
        }
        Ok(assign_display_names(&requests))
    }
}

/// Information reported once the native coordinator reaches [`Phase::Ready`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkReadyInfo {
    /// Negotiated EZSP protocol version (`8..=14`).
    pub version: EzspVersion,
    /// Stack type reported by the NCP.
    pub stack_type: u8,
    /// EmberZNet stack version reported by the NCP.
    pub stack_version: u16,
    /// `true` when this boot formed a new network; `false` when it resumed an existing one.
    pub formed: bool,
}

/// Current lifecycle status of the native coordinator driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorStatus {
    /// Connecting over ASHv2 and negotiating EZSP / network state.
    Starting,
    /// Network is up and ready for joining, reports, and commands.
    Ready(NetworkReadyInfo),
    /// Coordinator or ASH link failed.
    Failed(String),
    /// Coordinator loop stopped before or after reaching readiness.
    Stopped,
}

enum LoopCommand {
    PermitJoin {
        secs: PermitJoinSecs,
        reply: oneshot::Sender<SdkResult<()>>,
    },
    BusCommand {
        key: ThingKey,
        schema: SchemaTag,
        payload: serde_json::Value,
        reply: oneshot::Sender<SdkResult<()>>,
    },
}

struct DriverSetup {
    stream: Box<dyn NativeByteStream>,
    cmd_rx: mpsc::Receiver<LoopCommand>,
    status_tx: watch::Sender<CoordinatorStatus>,
    ash_config: AshConfig,
    coord_config: CoordinatorConfig,
    persist_on_up: Option<StoredNetwork>,
}

/// Shared control state for [`NativeZigbeeAdapter`].
pub struct NativeZigbeeShared {
    network_store: VaultNetworkStore,
    command_timeout: Duration,
    cmd_tx: mpsc::Sender<LoopCommand>,
    status_rx: watch::Receiver<CoordinatorStatus>,
    devices_tx: watch::Sender<Vec<DeviceInfo>>,
    devices_rx: watch::Receiver<Vec<DeviceInfo>>,
    // LOCK-JUSTIFICATION: synchronous one-shot take shared between `Adapter::run` Drop cleanup and the `on_run` task.
    setup: Mutex<Option<DriverSetup>>,
    declared_names: BTreeMap<ThingKey, String>,
}

/// Publishes [`CoordinatorStatus::Stopped`] if `Adapter::run` exits or is cancelled before
/// `run_native_loop` claims [`DriverSetup`].
struct SetupDropGuard<'a>(&'a NativeZigbeeShared);

impl Drop for SetupDropGuard<'_> {
    fn drop(&mut self) {
        if let Some(setup) = self.0.take_setup() {
            setup.status_tx.send_replace(CoordinatorStatus::Stopped);
        }
    }
}

impl NativeZigbeeShared {
    fn take_setup(&self) -> Option<DriverSetup> {
        self.setup
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Returns the vault persistence handle for this coordinator's network keys.
    #[must_use]
    pub fn network_store(&self) -> &VaultNetworkStore {
        &self.network_store
    }

    /// Returns a snapshot of the current coordinator status.
    #[must_use]
    pub fn status(&self) -> CoordinatorStatus {
        self.status_rx.borrow().clone()
    }

    /// Returns a snapshot of all devices currently tracked by the coordinator.
    #[must_use]
    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.devices_rx.borrow().clone()
    }

    /// Waits until the coordinator reaches [`CoordinatorStatus::Ready`], fails, or stops.
    pub async fn wait_network_up(&self) -> SdkResult<NetworkReadyInfo> {
        let mut rx = self.status_rx.clone();
        loop {
            match rx.borrow_and_update().clone() {
                CoordinatorStatus::Ready(info) => return Ok(info),
                CoordinatorStatus::Failed(reason) => return Err(SdkError::Protocol(reason)),
                CoordinatorStatus::Stopped => {
                    return Err(SdkError::Protocol(
                        "native Zigbee coordinator stopped before network came up".to_string(),
                    ));
                }
                CoordinatorStatus::Starting => {}
            }
            if rx.changed().await.is_err() {
                return Err(SdkError::Protocol(
                    "native Zigbee coordinator stopped before network came up".to_string(),
                ));
            }
        }
    }

    /// Opens (or, with [`PermitJoinSecs::CLOSED`], closes) Zigbee network joining.
    ///
    /// Strictly accepts [`PermitJoinSecs`] (`0..=254`, never `255`).
    pub async fn permit_join(&self, secs: PermitJoinSecs) -> SdkResult<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(LoopCommand::PermitJoin {
                secs,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                SdkError::Protocol("native Zigbee coordinator loop is not running".to_string())
            })?;
        tokio::time::timeout(self.command_timeout, reply_rx)
            .await
            .map_err(|_| SdkError::Timeout("Zigbee permit-join timed out".to_string()))?
            .map_err(|_| {
                SdkError::Protocol(
                    "native Zigbee coordinator stopped during permit-join".to_string(),
                )
            })?
    }
}

/// Native Zigbee coordinator [`Adapter`] backed by `wrath-zigbee` over any async byte stream.
pub struct NativeZigbeeAdapter {
    app: Arc<AdapterApp<NativeZigbeeShared>>,
}

impl NativeZigbeeAdapter {
    /// Builds a native Zigbee coordinator adapter over any `AsyncRead + AsyncWrite` byte stream
    /// and a shared [`VaultStore`].
    ///
    /// If the vault already holds a persisted Zigbee network under `(principal, network_slot)`,
    /// those keys and parameters are used. Otherwise `config.initial_network` is used to form a
    /// network and sealed into the vault as `SecretKind::RadioKey { protocol: "zigbee" }` once
    /// that network comes up. If the NCP resumes a network it already holds, these unused keys
    /// are discarded and the vault is left empty.
    pub fn new<S>(config: NativeZigbeeConfig, vault: Arc<VaultStore>, stream: S) -> SdkResult<Self>
    where
        S: NativeByteStream + 'static,
    {
        config.validate()?;
        let declared_names = config.declared_display_names()?;

        let principal = PrincipalId::new(format!("/adapters/{}", config.name.trim()))?;
        let bus_path = Path::new(BUS_PATH)?;
        let network_store =
            VaultNetworkStore::new(vault, principal.clone(), config.network_slot.clone());

        let (active_network, persist_on_up) = match network_store
            .load()
            .map_err(|err| SdkError::Protocol(err.to_string()))?
        {
            Some(persisted) => (persisted, None),
            None => {
                let initial = config.initial_network.as_ref().ok_or_else(|| {
                    SdkError::Protocol(
                        "no Zigbee network persisted in vault and no initial_network configured"
                            .to_string(),
                    )
                })?;
                let copy = initial
                    .try_clone()
                    .map_err(|err| SdkError::Protocol(err.to_string()))?;
                let to_persist = initial
                    .try_clone()
                    .map_err(|err| SdkError::Protocol(err.to_string()))?;
                (copy, Some(to_persist))
            }
        };

        let mut coord_config = CoordinatorConfig::new(active_network.into_network_settings());
        coord_config.form_if_missing = config.form_if_missing;
        coord_config.command_timeout_ms = duration_to_ms(config.command_timeout);
        coord_config.network_up_timeout_ms = duration_to_ms(config.network_up_timeout);
        coord_config.interview_timeout_ms = duration_to_ms(config.interview_timeout);
        coord_config.interview_attempts = config.interview_attempts;
        coord_config.max_devices = config.max_devices;

        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (status_tx, status_rx) = watch::channel(CoordinatorStatus::Starting);
        let (devices_tx, devices_rx) = watch::channel(Vec::new());

        let setup = DriverSetup {
            stream: Box::new(stream),
            cmd_rx,
            status_tx,
            ash_config: config.ash_config,
            coord_config,
            persist_on_up,
        };

        let shared = NativeZigbeeShared {
            network_store,
            command_timeout: config.command_timeout,
            cmd_tx,
            status_rx,
            devices_tx,
            devices_rx,
            setup: Mutex::new(Some(setup)),
            declared_names,
        };

        let mut builder = AdapterApp::builder(config.name.trim(), config.owned_prefix.as_str())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress(EgressRule::None)
            .emit_schemas(emitted_schema_names())
            .emit_schema(adapter_ack_name())
            .accept_schemas(command_schema_names())
            .accept_schema(identify_request())
            .request_delivery(DeliveryClass::Reliable { capacity: 64 })
            .with_state(shared);

        for schema in native_zigbee_schemas() {
            builder = builder.grant(register_schema_grant(
                &principal,
                &bus_path,
                schema.name.clone(),
            ));
        }
        for schema in [adapter_ack_schema(), adapter_error_schema()] {
            builder = builder.grant(register_schema_grant(
                &principal,
                &bus_path,
                schema.name.clone(),
            ));
        }

        for (path, emitted, accepted) in config.declared_things()? {
            builder = builder.mount_thing(path, emitted, accepted)?;
        }

        let app =
            builder
                .on_init(|rt: AdapterRuntime<NativeZigbeeShared>| async move {
                    register_descriptors(&rt)?;
                    Ok(())
                })
                .on_run(|rt: AdapterRuntime<NativeZigbeeShared>| async move {
                    run_native_loop(rt).await
                })
                .on_request_json(
                    format!("{}/**", config.owned_prefix.trim_end_matches('/')),
                    SchemaPattern::Any,
                    |req: RequestContext<NativeZigbeeShared>| async move {
                        handle_bus_command(req).await
                    },
                )?
                .build()?;

        Ok(Self { app: Arc::new(app) })
    }

    /// Shared handle for status, devices, vault inspection, and permit-join.
    #[must_use]
    pub fn shared(&self) -> Arc<NativeZigbeeShared> {
        self.app.state_arc()
    }

    /// Waits until schemas are registered, declared things are mounted, and routes are live.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }

    /// Waits until the coordinator has negotiated EZSP, brought the Zigbee network up, and
    /// persisted the network keys in the vault when it formed the network.
    pub async fn wait_network_up(&self) -> SdkResult<NetworkReadyInfo> {
        self.app.state().wait_network_up().await
    }

    /// Opens or closes Zigbee network joining, accepting strictly [`PermitJoinSecs`] (`0..=254`).
    pub async fn permit_join(&self, secs: PermitJoinSecs) -> SdkResult<()> {
        self.app.state().permit_join(secs).await
    }

    /// Snapshot of currently tracked Zigbee devices.
    #[must_use]
    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.app.state().devices()
    }

    /// Vault network store handle.
    #[must_use]
    pub fn network_store(&self) -> &VaultNetworkStore {
        self.app.state().network_store()
    }

    /// Returns this adapter as an `Arc<dyn Adapter>` for supervisor mounting.
    #[must_use]
    pub fn into_shared_adapter(self) -> Arc<dyn Adapter> {
        Arc::new(self) as Arc<dyn Adapter>
    }
}

#[async_trait]
impl Adapter for NativeZigbeeAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let _guard = SetupDropGuard(self.app.state());
        self.app.run(ctx, shutdown).await
    }
}

fn duration_to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
}

fn register_schema_grant(principal: &PrincipalId, bus_path: &Path, schema: SchemaName) -> Grant {
    Grant::new(
        principal.clone(),
        BusAction::RegisterSchema,
        GrantTarget::ExactPath(bus_path.clone()),
        SchemaPattern::Exact(schema),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_follow_new(true)
}

fn register_descriptors(rt: &AdapterRuntime<NativeZigbeeShared>) -> Result<(), CoreError> {
    wrath_adapter_sdk::register_definitions(
        rt.ctx(),
        native_zigbee_schemas()
            .into_iter()
            .chain([adapter_ack_schema(), adapter_error_schema()]),
    )
}

struct MountedThing {
    handle: ThingHandle,
    last: Option<serde_json::Value>,
}

// Keep only unsent bytes. Partial writes never leave an offset into a new buffer.
enum SendState {
    Idle,
    Partial(VecDeque<u8>),
}
impl SendState {
    fn queue(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        match self {
            Self::Idle => *self = Self::Partial(bytes.iter().copied().collect()),
            Self::Partial(pending) => pending.extend(bytes),
        }
    }

    fn chunk(&self) -> &[u8] {
        match self {
            Self::Idle => &[],
            Self::Partial(pending) => pending.as_slices().0,
        }
    }

    fn advance(&mut self, written: usize) {
        if let Self::Partial(pending) = self {
            if written >= pending.len() {
                *self = Self::Idle;
            } else {
                pending.drain(..written);
            }
        }
    }
}

// EZSP failures identify only the command type. Reserve one slot until the
// engine's command is retired (cancelled while still queued, or finished once
// dispatched), even after the original caller's reservation expires.
enum PermitJoinWaiter {
    Idle,
    Awaiting {
        secs: PermitJoinSecs,
        reply: oneshot::Sender<SdkResult<()>>,
        deadline: ZigbeeInstant,
    },
    Retiring {
        secs: PermitJoinSecs,
    },
}
impl PermitJoinWaiter {
    /// Returns the deadline of the active caller reservation, if any.
    fn deadline(&self) -> Option<ZigbeeInstant> {
        match self {
            Self::Idle | Self::Retiring { .. } => None,
            Self::Awaiting { deadline, .. } => Some(*deadline),
        }
    }

    /// Expires a due caller reservation, cancelling any still-queued engine command and
    /// holding the slot in `Retiring` while an already-dispatched command remains pending.
    fn expire(&mut self, now: ZigbeeInstant, engine: &mut CoordinatorEngine) {
        let current = std::mem::replace(self, Self::Idle);
        *self = match current {
            Self::Idle => Self::Idle,
            Self::Awaiting {
                secs,
                reply,
                deadline,
            } if now >= deadline => {
                let _ = reply.send(Err(SdkError::Timeout(
                    "Zigbee permit-join timed out".to_string(),
                )));
                Self::retire_or_idle(secs, engine)
            }
            awaiting @ Self::Awaiting { .. } => awaiting,
            Self::Retiring { secs } => Self::retire_or_idle(secs, engine),
        };
    }

    fn retire_or_idle(secs: PermitJoinSecs, engine: &mut CoordinatorEngine) -> Self {
        let _ = engine.cancel_queued_permit_join();
        if engine.has_pending_permit_join() {
            Self::Retiring { secs }
        } else {
            Self::Idle
        }
    }

    fn complete(&mut self, result: SdkResult<()>) {
        match std::mem::replace(self, Self::Idle) {
            Self::Awaiting { reply, .. } => {
                let _ = reply.send(result);
            }
            Self::Idle | Self::Retiring { .. } => {}
        }
    }

    fn changed(&mut self, secs: PermitJoinSecs) {
        match self {
            Self::Awaiting { secs: expected, .. } | Self::Retiring { secs: expected }
                if *expected == secs =>
            {
                self.complete(Ok(()));
            }
            Self::Idle | Self::Awaiting { .. } | Self::Retiring { .. } => {}
        }
    }
}

struct LoopState {
    ash: AshLink,
    engine: CoordinatorEngine,
    projector: NativeProjector,
    mounted: BTreeMap<String, MountedThing>,
    ezsp_pending: VecDeque<AshPayload>,
    send: SendState,
    permit: PermitJoinWaiter,
    /// How long a permit-join reservation is held waiting for its terminal event.
    permit_reserve_ms: u64,
    driver: DriverLifecycle,
    status_tx: watch::Sender<CoordinatorStatus>,
}

impl LoopState {
    fn next_deadline(&self) -> Option<ZigbeeInstant> {
        earliest_deadline(
            earliest_deadline(self.ash.poll_timeout(), self.engine.poll_timeout()),
            self.permit.deadline(),
        )
    }

    fn handle_timeout(&mut self, now: ZigbeeInstant) {
        self.permit.expire(now, &mut self.engine);
        self.ash.handle_timeout(now);
        self.engine.handle_timeout(now);
    }

    fn handle_inbound_frame(
        &mut self,
        bytes: &[u8],
        now: ZigbeeInstant,
    ) -> Result<(), CoordinatorError> {
        self.permit.expire(now, &mut self.engine);
        self.engine.handle_frame(bytes, now)
    }

    fn step_driver(
        &mut self,
        rt: &AdapterRuntime<NativeZigbeeShared>,
        shared: &NativeZigbeeShared,
        event: DriverEvent,
    ) {
        let mut pending = VecDeque::from([event]);
        while let Some(next) = pending.pop_front() {
            for effect in self.driver.step(next) {
                match effect {
                    DriverEffect::PersistNetwork(network) => {
                        match shared.network_store.save(&network) {
                            Ok(()) => pending.push_back(DriverEvent::NetworkPersisted),
                            Err(err) => {
                                let reason =
                                    format!("failed to persist Zigbee network in vault: {err}");
                                tracing::error!(
                                    error = %err,
                                    "failed to persist Zigbee network in vault"
                                );
                                pending.push_back(DriverEvent::Fail(reason));
                            }
                        }
                    }
                    DriverEffect::PublishStatus(status) => {
                        self.status_tx.send_replace(status);
                    }
                    DriverEffect::MarkConnected => rt.connected(),
                    DriverEffect::MarkNotConnected(reason) => rt.not_connected(reason),
                    DriverEffect::FailPermit(reason) => {
                        self.permit.complete(Err(SdkError::Protocol(reason)));
                    }
                }
            }
        }
    }
}

impl Drop for LoopState {
    fn drop(&mut self) {
        if !self.driver.is_terminal() {
            let _ = self.driver.step(DriverEvent::Shutdown);
            self.status_tx.send_replace(self.driver.status());
        }
        self.permit.complete(Err(SdkError::Protocol(
            "native Zigbee coordinator stopped".to_string(),
        )));
    }
}

fn earliest_deadline(a: Option<ZigbeeInstant>, b: Option<ZigbeeInstant>) -> Option<ZigbeeInstant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

async fn run_native_loop(rt: AdapterRuntime<NativeZigbeeShared>) -> SdkResult<()> {
    let shared = rt.state_arc();
    let Some(setup) = shared.take_setup() else {
        return Err(SdkError::Protocol(
            "native Zigbee byte stream was already consumed".to_string(),
        ));
    };

    let start = tokio::time::Instant::now();
    let now = |origin: tokio::time::Instant| -> ZigbeeInstant {
        let millis = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        ZigbeeInstant::from_millis(millis)
    };

    let t0 = now(start);
    // Twice the engine's own command timeout, so its terminal event normally arrives first.
    let permit_reserve_ms = setup.coord_config.command_timeout_ms.saturating_mul(2);
    let mut state = LoopState {
        ash: AshLink::new(setup.ash_config, t0),
        engine: CoordinatorEngine::new(setup.coord_config),
        projector: NativeProjector::new(),
        mounted: BTreeMap::new(),
        ezsp_pending: VecDeque::new(),
        send: SendState::Idle,
        permit: PermitJoinWaiter::Idle,
        permit_reserve_ms,
        driver: DriverLifecycle::new(setup.persist_on_up),
        status_tx: setup.status_tx,
    };

    let (mut reader, mut writer) = tokio::io::split(setup.stream);
    let mut cmd_rx = setup.cmd_rx;
    let mut cmd_open = true;
    let mut shutdown = rt.shutdown();
    let mut read_buf = [0u8; 512];

    if *shutdown.borrow() {
        state.step_driver(&rt, &shared, DriverEvent::Shutdown);
        return Ok(());
    }

    // A declared device is shown by its name before it joins.
    for (key, name) in &shared.declared_names {
        let Some(thing) = thing_path(&rt, key).and_then(|path| rt.thing(path)) else {
            continue;
        };
        if let Err(err) = names::publish(&thing, name) {
            tracing::warn!(key = %key, error = %err, "hub did not take the name of a Zigbee device");
        }
    }

    // Queue initial CANCEL + RST bytes before entering select.
    drain_stack(&rt, &shared, &mut state, t0);

    loop {
        if state.driver.is_terminal() {
            break;
        }
        let chunk = state.send.chunk();
        let deadline = state.next_deadline();
        let timer = async {
            match deadline {
                Some(at) => {
                    let target = start + Duration::from_millis(at.as_millis());
                    tokio::time::sleep_until(target).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => {
                state.step_driver(&rt, &shared, DriverEvent::Shutdown);
                break;
            }
            write_res = writer.write(chunk), if !chunk.is_empty() => {
                match write_res {
                    Ok(0) => {
                        let reason = "Zigbee serial stream closed while writing".to_string();
                        state.step_driver(&rt, &shared, DriverEvent::Fail(reason));
                        break;
                    }
                    Ok(n) => state.send.advance(n),
                    Err(err) => {
                        let reason = format!("Zigbee serial stream write error: {err}");
                        tracing::warn!(error = %err, "Zigbee serial write failed");
                        state.step_driver(&rt, &shared, DriverEvent::Fail(reason));
                        break;
                    }
                }
            }
            read_res = reader.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        let reason = "Zigbee serial stream closed (EOF)".to_string();
                        state.step_driver(&rt, &shared, DriverEvent::Fail(reason));
                        break;
                    }
                    Ok(n) => {
                        let t = now(start);
                        state.ash.handle_bytes(&read_buf[..n], t);
                        drain_stack(&rt, &shared, &mut state, t);
                    }
                    Err(err) => {
                        let reason = format!("Zigbee serial stream read error: {err}");
                        tracing::warn!(error = %err, "Zigbee serial read failed");
                        state.step_driver(&rt, &shared, DriverEvent::Fail(reason));
                        break;
                    }
                }
            }
            () = timer => {
                let t = now(start);
                state.handle_timeout(t);
                drain_stack(&rt, &shared, &mut state, t);
                state.permit.expire(t, &mut state.engine);
            }
            maybe_cmd = cmd_rx.recv(), if cmd_open => {
                match maybe_cmd {
                    Some(cmd) => {
                        let t = now(start);
                        handle_loop_command(cmd, &mut state, t);
                        drain_stack(&rt, &shared, &mut state, t);
                    }
                    None => {
                        cmd_open = false;
                    }
                }
            }
        }
    }

    state.step_driver(&rt, &shared, DriverEvent::Shutdown);
    Ok(())
}

fn handle_loop_command(cmd: LoopCommand, state: &mut LoopState, now: ZigbeeInstant) {
    state.permit.expire(now, &mut state.engine);
    match cmd {
        LoopCommand::PermitJoin { secs, reply } => {
            if !matches!(state.permit, PermitJoinWaiter::Idle) {
                let _ = reply.send(Err(SdkError::handler(
                    "busy",
                    "a permit-join command is already pending",
                )));
                return;
            }
            match state.engine.permit_join(secs, now) {
                Ok(()) => {
                    let deadline = now.saturating_add_millis(state.permit_reserve_ms);
                    state.permit = PermitJoinWaiter::Awaiting { secs, reply, deadline };
                }
                Err(err) => {
                    let _ = reply.send(Err(SdkError::Protocol(err.to_string())));
                }
            }
        }
        LoopCommand::BusCommand {
            key,
            schema,
            payload,
            reply,
        } => {
            let resolved = match state.projector.resolve_command(&key, &schema, &payload) {
                Ok(resolved) => resolved,
                Err(err) => {
                    let _ = reply.send(Err(SdkError::handler(err.code(), err.to_string())));
                    return;
                }
            };
            // Commands never emit optimistic state (especially Critical lock@1 and cover@1):
            // we only transmit the ZCL action(s) and wait for the device's own attribute report.
            for action in resolved.actions {
                let send_res = match action {
                    NativeZclAction::ClusterCommand(cluster_cmd) => state.engine.send_command(
                        resolved.node,
                        resolved.endpoint,
                        &cluster_cmd,
                        now,
                    ),
                    NativeZclAction::WriteAttributes { cluster, records } => {
                        let tsn = state.engine.next_zcl_tsn();
                        match ZclFrame::global(
                            tsn,
                            ZclDirection::ClientToServer,
                            &GlobalCommand::WriteAttributes(records),
                        ) {
                            Ok(frame) => state.engine.send_zcl(
                                resolved.node,
                                resolved.endpoint,
                                cluster,
                                &frame,
                                now,
                            ),
                            Err(err) => Err(err.into()),
                        }
                    }
                };
                if let Err(err) = send_res {
                    let _ = reply.send(Err(SdkError::Protocol(err.to_string())));
                    return;
                }
            }
            let _ = reply.send(Ok(()));
        }
    }
}

fn drain_stack(
    rt: &AdapterRuntime<NativeZigbeeShared>,
    shared: &NativeZigbeeShared,
    state: &mut LoopState,
    now: ZigbeeInstant,
) {
    for _ in 0..64 {
        let mut progressed = false;

        while let Some(link_event) = state.ash.poll_event() {
            progressed = true;
            match link_event {
                LinkEvent::Connected(_) => {
                    if state.engine.phase() == Phase::Idle {
                        state.engine.start(now);
                    }
                }
                LinkEvent::Failed(failure) => {
                    let reason = format!("Zigbee ASH link failed: {failure:?}");
                    tracing::warn!(failure = ?failure, "Zigbee ASH link failed");
                    state.step_driver(rt, shared, DriverEvent::Fail(reason));
                    return;
                }
            }
        }

        while let Some(payload) = state.ash.poll_received() {
            progressed = true;
            if let Err(err) = state.handle_inbound_frame(payload.as_bytes(), now) {
                tracing::warn!(error = %err, "native Zigbee EZSP frame rejected");
            }
        }

        while let Some(event) = state.engine.poll_event() {
            progressed = true;
            handle_coordinator_event(rt, shared, state, event, now);
            if state.driver.is_terminal() {
                return;
            }
        }

        while let Some(ezsp_bytes) = state.engine.poll_transmit() {
            progressed = true;
            match AshPayload::new(ezsp_bytes) {
                Ok(payload) => state.ezsp_pending.push_back(payload),
                Err(err) => {
                    tracing::warn!(error = %err, "outgoing EZSP frame exceeded ASH size limits");
                }
            }
        }

        if state.ash.state() == LinkState::Connected {
            while let Some(payload) = state.ezsp_pending.pop_front() {
                match state.ash.send(payload.clone(), now) {
                    Ok(()) => {
                        progressed = true;
                    }
                    Err(AshError::Backpressure) => {
                        state.ezsp_pending.push_front(payload);
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "ASH send failed");
                        break;
                    }
                }
            }
        }

        while let Some(wire_bytes) = state.ash.poll_transmit() {
            progressed = true;
            state.send.queue(&wire_bytes);
        }

        if !progressed {
            break;
        }
    }
}

fn handle_coordinator_event(
    rt: &AdapterRuntime<NativeZigbeeShared>,
    shared: &NativeZigbeeShared,
    state: &mut LoopState,
    event: CoordinatorEvent,
    now: ZigbeeInstant,
) {
    match &event {
        CoordinatorEvent::NcpVersion {
            version,
            stack_type,
            stack_version,
        } => {
            state.step_driver(
                rt,
                shared,
                DriverEvent::NcpVersion(NegotiatedVersion {
                    version: *version,
                    stack_type: *stack_type,
                    stack_version: *stack_version,
                }),
            );
        }
        CoordinatorEvent::NetworkUp { formed } => {
            let was_ready = state.driver.is_ready();
            state.step_driver(rt, shared, DriverEvent::NetworkUp { formed: *formed });
            if was_ready || !state.driver.is_ready() {
                return;
            }
        }
        CoordinatorEvent::NetworkDown => {
            state.step_driver(rt, shared, DriverEvent::NetworkDown);
        }
        CoordinatorEvent::PermitJoinChanged(secs) => state.permit.changed(*secs),
        CoordinatorEvent::CommandFailed { frame_id, error } => {
            if *frame_id == FrameId::PERMIT_JOINING {
                state
                    .permit
                    .complete(Err(SdkError::Protocol(error.to_string())));
            }
        }
        CoordinatorEvent::DeviceJoined { .. }
        | CoordinatorEvent::DeviceAnnounced { .. }
        | CoordinatorEvent::DeviceInterviewed { .. }
        | CoordinatorEvent::InterviewFailed { .. }
        | CoordinatorEvent::DeviceLeft { .. } => {
            let _ = shared.devices_tx.send(state.engine.devices());
        }
        CoordinatorEvent::Failed(err) => {
            let reason = format!("Zigbee coordinator failed: {err}");
            tracing::warn!(error = %err, "Zigbee coordinator failed");
            state.step_driver(rt, shared, DriverEvent::Fail(reason));
            return;
        }
        _ => {}
    }

    let projected = state.projector.apply_event(&event);
    apply_projected_output(rt, state, projected, now);
}

fn apply_projected_output(
    rt: &AdapterRuntime<NativeZigbeeShared>,
    state: &mut LoopState,
    projected: ProjectedOutput,
    now: ZigbeeInstant,
) {
    for mount in projected.mounts {
        let _ = ensure_mounted(
            rt,
            &mut state.mounted,
            &mount.key,
            &[mount.schema],
            mount.identifiable,
        );
    }

    for delta in projected.deltas {
        match delta {
            ThingDelta::Upsert {
                key,
                schemas,
                state: payload,
            } => {
                let Some(primary) = schemas.first() else {
                    continue;
                };
                let Ok(schema_name) = SchemaName::parse(primary.as_str()) else {
                    continue;
                };
                let identifiable = state.projector.is_key_identifiable(&key);
                let Some(mounted) =
                    ensure_mounted(rt, &mut state.mounted, &key, &schemas, identifiable)
                else {
                    state.projector.note_upsert_failed(&key, &payload);
                    continue;
                };
                if mounted.last.as_ref() == Some(&payload) {
                    continue;
                }
                match mounted.handle.emit(schema_name, payload.clone()) {
                    Ok(_) => mounted.last = Some(payload),
                    Err(err) => {
                        state.projector.note_upsert_failed(&key, &payload);
                        tracing::warn!(
                            key = %key,
                            error = %err,
                            "hub refused Zigbee update; protected device may need pinning"
                        );
                    }
                }
            }
            ThingDelta::Emit {
                key,
                schema,
                payload,
            } => {
                let Ok(schema_name) = SchemaName::parse(schema.as_str()) else {
                    continue;
                };
                let identifiable = state.projector.is_key_identifiable(&key);
                let Some(mounted) = ensure_mounted(
                    rt,
                    &mut state.mounted,
                    &key,
                    std::slice::from_ref(&schema),
                    identifiable,
                ) else {
                    continue;
                };
                if let Err(err) = mounted.handle.emit(schema_name, payload) {
                    tracing::warn!(key = %key, error = %err, "hub refused Zigbee event");
                }
            }
            ThingDelta::Remove { key } => {
                if let Some(mounted) = state.mounted.remove(key.as_str()) {
                    crate::adapter::retire(rt.ctx(), &mounted.handle);
                }
            }
        }
    }

    for (key, name) in projected.names {
        let identifiable = state.projector.is_key_identifiable(&key);
        let Some((_, capability)) = parse_capability_key(&key) else {
            continue;
        };
        let Ok(schema) = SchemaTag::new(capability.schema_tag()) else {
            continue;
        };
        let Some(mounted) = ensure_mounted(
            rt,
            &mut state.mounted,
            &key,
            std::slice::from_ref(&schema),
            identifiable,
        ) else {
            continue;
        };
        if let Err(err) = names::publish(&mounted.handle, &name) {
            tracing::warn!(key = %key, error = %err, "hub did not take the name of a Zigbee device");
        }
    }

    for (node, ep, cluster, attrs) in projected.follow_up_reads {
        if let Err(err) = state.engine.read_attributes(node, ep, cluster, attrs, now) {
            tracing::warn!(error = %err, "failed to enqueue follow-up ZCL read");
        }
    }

    for (node, ep, cmd) in projected.follow_up_commands {
        if let Err(err) = state.engine.send_command(node, ep, &cmd, now) {
            tracing::warn!(error = %err, "failed to enqueue follow-up ZCL command");
        }
    }
}

fn ensure_mounted<'a>(
    rt: &AdapterRuntime<NativeZigbeeShared>,
    mounted: &'a mut BTreeMap<String, MountedThing>,
    key: &ThingKey,
    schemas: &[SchemaTag],
    identifiable: bool,
) -> Option<&'a mut MountedThing> {
    if !mounted.contains_key(key.as_str()) {
        let path = thing_path(rt, key)?;
        // Resolve the live identity even if the SDK cached an earlier mount.
        let mut emitted: Vec<SchemaName> = schemas
            .iter()
            .filter_map(|tag| SchemaName::parse(tag.as_str()).ok())
            .collect();
        if emitted.is_empty() {
            return None;
        }
        // A capability thing is shown by its own name.
        if parse_capability_key(key).is_some() && !emitted.contains(&names::name()) {
            emitted.push(names::name());
        }
        let accepted = accepted_schemas(key, &emitted, identifiable);
        match rt.mount_thing(path, emitted, accepted) {
            Ok(handle) => {
                mounted.insert(
                    key.as_str().to_string(),
                    MountedThing { handle, last: None },
                );
            }
            Err(err) => {
                tracing::warn!(key = %key, error = %err, "could not add native Zigbee device");
                return None;
            }
        }
    }
    mounted.get_mut(key.as_str())
}

fn accepted_schemas(key: &ThingKey, emitted: &[SchemaName], identifiable: bool) -> Vec<SchemaName> {
    let mut accepted = Vec::new();
    if let Some((_, capability)) = parse_capability_key(key) {
        if capability.is_commandable() {
            if let Ok(schema) = SchemaName::parse(capability.schema_tag()) {
                if emitted.contains(&schema) {
                    accepted.push(schema);
                }
            }
        }
    }
    if identifiable {
        accepted.push(identify_request());
    }
    accepted
}

fn thing_path(rt: &AdapterRuntime<NativeZigbeeShared>, key: &ThingKey) -> Option<String> {
    let prefix = rt
        .ctx()
        .manifest()
        .owned_prefix
        .as_str()
        .trim_end_matches('/');
    let path = format!("{prefix}/{key}");
    Path::new(path.as_str()).ok()?;
    Some(path)
}

fn key_from_path(prefix: &str, path: &str) -> Option<ThingKey> {
    let prefix = prefix.trim_end_matches('/');
    let rest = path.strip_prefix(prefix)?.trim_start_matches('/');
    if rest.is_empty() {
        return None;
    }
    ThingKey::new(rest).ok()
}

async fn handle_bus_command(req: RequestContext<NativeZigbeeShared>) -> SdkResult<HandlerResponse> {
    let shared = req.state_arc();
    let prefix = req
        .runtime
        .ctx()
        .manifest()
        .owned_prefix
        .as_str()
        .to_string();
    let key = key_from_path(&prefix, req.path().as_str())
        .ok_or_else(|| SdkError::handler("invalid_key", "request path names no thing"))?;
    let schema = SchemaTag::new(req.schema().as_str())
        .map_err(|err| SdkError::handler("invalid_schema", err.to_string()))?;
    let payload = req.payload().clone();

    let (reply_tx, reply_rx) = oneshot::channel();
    shared
        .cmd_tx
        .send(LoopCommand::BusCommand {
            key,
            schema,
            payload,
            reply: reply_tx,
        })
        .await
        .map_err(|_| {
            SdkError::Protocol("native Zigbee coordinator loop is not running".to_string())
        })?;

    tokio::time::timeout(shared.command_timeout, reply_rx)
        .await
        .map_err(|_| SdkError::Timeout("native Zigbee command timed out".to_string()))?
        .map_err(|_| {
            SdkError::Protocol("native Zigbee coordinator stopped during command".to_string())
        })??;

    Ok(HandlerResponse::with_schema(
        adapter_ack_name(),
        json!({ "ok": true }),
    ))
}

#[cfg(test)]
mod tests {
    use wrath_zigbee::ezsp::{
        Callback, EzspFrame, FrameControl, FrameFormat, Response, Status, VersionInfo,
    };
    use wrath_zigbee::ids::{
        EndpointId, ExtendedPanId, LinkKey, NetworkKey, PanId, RadioChannel, TxPower, UnicastAddr,
    };
    use wrath_zigbee::zcl::clusters::{ClusterCommand, OnOffCommand};

    use super::*;

    fn sample_network() -> StoredNetwork {
        StoredNetwork::new(
            PanId::new(0x1A62).expect("pan"),
            ExtendedPanId::new([0xAA; 8]).expect("epan"),
            RadioChannel::new(15).expect("channel"),
            TxPower::new(5).expect("tx power"),
            NetworkKey::new([0x33; 16]).expect("net key"),
            LinkKey::zigbee_alliance_09(),
        )
    }

    #[test]
    fn partial_writes_preserve_only_unsent_bytes() {
        let mut send = SendState::Idle;
        send.queue(&[]);
        assert!(send.chunk().is_empty());
        send.queue(&[1, 2, 3]);
        send.advance(2);
        send.queue(&[4, 5]);
        for expected in [3, 4, 5] {
            assert_eq!(send.chunk().first(), Some(&expected));
            send.advance(1);
        }
        assert!(matches!(send, SendState::Idle));
        send.queue(&[6]);
        send.advance(usize::MAX);
        assert!(send.chunk().is_empty());
    }

    #[test]
    fn a_permit_reservation_without_a_reply_expires_at_its_deadline() {
        let mut engine = CoordinatorEngine::new(CoordinatorConfig::new(
            sample_network().into_network_settings(),
        ));
        let (reply, mut rx) = oneshot::channel();
        let mut waiter = PermitJoinWaiter::Awaiting {
            secs: PermitJoinSecs::CLOSED,
            reply,
            deadline: ZigbeeInstant::from_millis(10_000),
        };
        waiter.expire(ZigbeeInstant::from_millis(9_999), &mut engine);
        assert!(matches!(waiter, PermitJoinWaiter::Awaiting { .. }));
        waiter.expire(ZigbeeInstant::from_millis(10_000), &mut engine);
        assert!(matches!(waiter, PermitJoinWaiter::Idle));
        assert!(matches!(rx.try_recv(), Ok(Err(SdkError::Timeout(_)))));
    }

    #[test]
    fn unrelated_permit_events_do_not_release_the_pending_request() {
        let (reply, mut rx) = oneshot::channel();
        let mut waiter = PermitJoinWaiter::Awaiting {
            secs: PermitJoinSecs::CLOSED,
            reply,
            deadline: ZigbeeInstant::from_millis(10_000),
        };
        waiter.changed(PermitJoinSecs::MAX);
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        waiter.changed(PermitJoinSecs::CLOSED);
        assert!(rx.try_recv().unwrap().is_ok());
        assert!(matches!(waiter, PermitJoinWaiter::Idle));
    }

    #[test]
    fn config_rejects_reserved_prefixes_and_ncp_role() {
        assert!(NativeZigbeeConfig::new()
            .with_owned_prefix("/system/zigbee")
            .validate()
            .is_err());
        assert!(NativeZigbeeConfig::new()
            .with_ash_config(AshConfig::new(AshRole::Ncp))
            .validate()
            .is_err());
        assert!(NativeZigbeeConfig::new()
            .with_command_timeout(Duration::ZERO)
            .validate()
            .is_err());
        assert!(NativeZigbeeConfig::new().validate().is_ok());
    }

    #[test]
    fn declared_native_device_builds_deterministic_eui64_paths() {
        let lock_eui: Eui64 = "00:17:88:01:0b:cc:dd:ee".parse().expect("eui");
        let cfg = NativeZigbeeConfig::new()
            .with_initial_network(sample_network())
            .with_declared_devices([DeclaredNativeDevice::new(
                lock_eui,
                [ZigbeeCapability::Lock],
            )]);
        let things = cfg.declared_things().expect("declared things");
        let paths: Vec<&str> = things.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/zigbee/001788010bccddee/availability",
                "/zigbee/001788010bccddee/lock",
            ]
        );
        // The lock carries its name; it still accepts only its Critical command.
        assert!(things[1].1.contains(&names::name()));
        assert_eq!(things[1].2, vec![capability_schema(ZigbeeCapability::Lock).name]);
        assert!(!things[0].1.contains(&names::name()));
        let shown = cfg.declared_display_names().expect("names");
        assert_eq!(
            shown
                .get(&ThingKey::new("001788010bccddee/lock").unwrap())
                .map(String::as_str),
            Some("Zigbee ddee")
        );
    }

    #[test]
    fn requires_persisted_vault_network_or_initial_network() {
        let vault = Arc::new(VaultStore::in_memory());
        let (a, _b) = tokio::io::duplex(256);
        let err = NativeZigbeeAdapter::new(NativeZigbeeConfig::new(), vault, a)
            .err()
            .expect("missing network must fail");
        assert!(matches!(err, SdkError::Protocol(_)));
    }

    fn make_loop_state(t0: ZigbeeInstant) -> (LoopState, watch::Receiver<CoordinatorStatus>) {
        let (status_tx, status_rx) = watch::channel(CoordinatorStatus::Starting);
        let state = LoopState {
            ash: AshLink::new(AshConfig::new(AshRole::Host), t0),
            engine: CoordinatorEngine::new(CoordinatorConfig::new(
                sample_network().into_network_settings(),
            )),
            projector: NativeProjector::new(),
            mounted: BTreeMap::new(),
            ezsp_pending: VecDeque::new(),
            send: SendState::Idle,
            permit: PermitJoinWaiter::Idle,
            permit_reserve_ms: 10_000,
            driver: DriverLifecycle::new(None),
            status_tx,
        };
        (state, status_rx)
    }

    #[test]
    fn loop_next_deadline_includes_permit_join_reservation() {
        let t0 = ZigbeeInstant::from_millis(100);
        let (mut state, _status_rx) = make_loop_state(t0);
        let base = state.next_deadline();
        assert_eq!(state.permit.deadline(), None);

        let (reply, mut rx) = oneshot::channel();
        let permit_at = ZigbeeInstant::from_millis(50);
        assert!(base.is_none_or(|d| permit_at < d));
        state.permit = PermitJoinWaiter::Awaiting {
            secs: PermitJoinSecs::CLOSED,
            reply,
            deadline: permit_at,
        };
        assert_eq!(state.permit.deadline(), Some(permit_at));
        assert_eq!(state.next_deadline(), Some(permit_at));

        state.permit.expire(permit_at, &mut state.engine);
        assert_eq!(state.permit.deadline(), None);
        assert_eq!(state.next_deadline(), base);
        assert!(matches!(rx.try_recv(), Ok(Err(SdkError::Timeout(_)))));
    }

    fn encode_response(
        sequence: u8,
        frame_id: FrameId,
        parameters: Vec<u8>,
        format: FrameFormat,
    ) -> Vec<u8> {
        EzspFrame {
            sequence,
            control: FrameControl::RESPONSE,
            frame_id,
            parameters,
        }
        .encode(format)
        .expect("encode response")
    }

    fn bring_engine_ready(engine: &mut CoordinatorEngine, now: ZigbeeInstant) -> EzspVersion {
        let version = EzspVersion::new(13).expect("v13");
        let info = VersionInfo {
            protocol_version: 13,
            stack_type: 2,
            stack_version: 0x7430,
        };
        engine.start(now);
        for (expected_id, expected_fmt, params) in [
            (FrameId::VERSION, FrameFormat::Legacy, info.encode()),
            (FrameId::VERSION, FrameFormat::Extended, info.encode()),
            (
                FrameId::ADD_ENDPOINT,
                FrameFormat::Extended,
                Response::Status(Status::Success)
                    .encode(version)
                    .expect("ok"),
            ),
            (
                FrameId::NETWORK_INIT,
                FrameFormat::Extended,
                Response::Status(Status::Success)
                    .encode(version)
                    .expect("ok"),
            ),
        ] {
            let tx = engine.poll_transmit().expect("startup frame");
            let (frame, fmt) = EzspFrame::decode(&tx).expect("decode startup frame");
            assert_eq!(frame.frame_id, expected_id);
            assert_eq!(fmt, expected_fmt);
            let rsp = encode_response(frame.sequence, frame.frame_id, params, fmt);
            engine.handle_frame(&rsp, now).expect("handle startup rsp");
        }
        let cb = Callback::StackStatus(Status::NetworkUp);
        let cb_bytes = EzspFrame {
            sequence: 0xEE,
            control: FrameControl::ASYNC_CALLBACK,
            frame_id: cb.frame_id(),
            parameters: cb.encode(version).expect("encode cb"),
        }
        .encode(FrameFormat::Extended)
        .expect("encode cb frame");
        engine.handle_frame(&cb_bytes, now).expect("network up");
        assert_eq!(engine.phase(), Phase::Ready);
        while engine.poll_event().is_some() {}
        version
    }

    fn drain_permit_events(state: &mut LoopState) {
        while let Some(event) = state.engine.poll_event() {
            match event {
                CoordinatorEvent::PermitJoinChanged(secs) => state.permit.changed(secs),
                CoordinatorEvent::CommandFailed { frame_id, error }
                    if frame_id == FrameId::PERMIT_JOINING =>
                {
                    state
                        .permit
                        .complete(Err(SdkError::Protocol(error.to_string())));
                }
                _ => {}
            }
        }
    }

    fn enqueue_unicasts(engine: &mut CoordinatorEngine, count: usize, now: ZigbeeInstant) {
        let node = UnicastAddr::new(0x1234).expect("node");
        let ep = EndpointId::application(1).expect("ep");
        for _ in 0..count {
            engine
                .send_command(node, ep, &ClusterCommand::OnOff(OnOffCommand::On), now)
                .expect("enqueue unicast");
        }
    }

    #[test]
    fn expired_queued_permit_is_cancelled_before_next_request() {
        let t = ZigbeeInstant::from_millis;
        let (mut state, _status_rx) = make_loop_state(t(0));
        let version = bring_engine_ready(&mut state.engine, t(0));
        let secs = PermitJoinSecs::new(60).expect("60s");

        // Queue 3 slow unicasts (5s timeout each) ahead of permit-join (10s reservation).
        enqueue_unicasts(&mut state.engine, 3, t(0));
        let first_tx = state.engine.poll_transmit().expect("unicast 1");
        assert_eq!(
            EzspFrame::decode(&first_tx).expect("decode").0.frame_id,
            FrameId::SEND_UNICAST
        );

        let (reply1, mut rx1) = oneshot::channel();
        handle_loop_command(
            LoopCommand::PermitJoin {
                secs,
                reply: reply1,
            },
            &mut state,
            t(0),
        );

        // Unicast 1 times out at 5s; unicast 2 times out at 10s; unicast 3 is now in flight and
        // permit 1 is still queued behind it when its 10s reservation expires.
        state.engine.handle_timeout(t(5_000));
        assert!(state.engine.poll_transmit().is_some());
        drain_permit_events(&mut state);

        state.engine.handle_timeout(t(10_000));
        assert!(state.engine.poll_transmit().is_some());
        drain_permit_events(&mut state);
        state.permit.expire(t(10_000), &mut state.engine);

        assert!(matches!(rx1.try_recv(), Ok(Err(SdkError::Timeout(_)))));
        assert!(!state.engine.has_pending_permit_join());
        assert!(matches!(state.permit, PermitJoinWaiter::Idle));

        // A second same-duration permit is accepted and only ONE PERMIT_JOINING frame is ever sent.
        let (reply2, mut rx2) = oneshot::channel();
        handle_loop_command(
            LoopCommand::PermitJoin {
                secs,
                reply: reply2,
            },
            &mut state,
            t(10_001),
        );
        state.engine.handle_timeout(t(15_000));
        drain_permit_events(&mut state);
        assert!(matches!(
            rx2.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        let permit_tx = state.engine.poll_transmit().expect("permit 2 frame");
        let (permit_frame, _) = EzspFrame::decode(&permit_tx).expect("decode permit 2");
        assert_eq!(permit_frame.frame_id, FrameId::PERMIT_JOINING);

        let ok = Response::Status(Status::Success)
            .encode(version)
            .expect("ok");
        let rsp = encode_response(
            permit_frame.sequence,
            FrameId::PERMIT_JOINING,
            ok,
            FrameFormat::Extended,
        );
        state.engine.handle_frame(&rsp, t(15_010)).expect("rsp");
        drain_permit_events(&mut state);

        assert!(rx2.try_recv().expect("reply2").is_ok());
        assert!(state.engine.poll_transmit().is_none());
        assert!(!state.engine.has_pending_permit_join());
    }

    #[test]
    fn expired_queued_permit_is_not_dispatched_at_deadline_boundary() {
        let t = ZigbeeInstant::from_millis;
        let secs = PermitJoinSecs::new(60).expect("60s");

        // Exercise both engine-advancement paths at the exact 10s reservation deadline when
        // exactly two 5s unicasts sit ahead of the queued permit: a second unicast timeout and
        // an inbound response arriving at the deadline (e.g. reader.read winning biased select).
        for finish_via_response in [false, true] {
            let (mut state, _status_rx) = make_loop_state(t(0));
            let version = bring_engine_ready(&mut state.engine, t(0));

            enqueue_unicasts(&mut state.engine, 2, t(0));
            let first_tx = state.engine.poll_transmit().expect("unicast 1");
            assert_eq!(
                EzspFrame::decode(&first_tx).expect("decode").0.frame_id,
                FrameId::SEND_UNICAST
            );

            let (reply, mut rx) = oneshot::channel();
            handle_loop_command(LoopCommand::PermitJoin { secs, reply }, &mut state, t(0));

            // Unicast 1 times out at 5s and dispatches unicast 2 (deadline 10s); permit stays queued.
            state.handle_timeout(t(5_000));
            let second_tx = state.engine.poll_transmit().expect("unicast 2");
            let (second_frame, _) = EzspFrame::decode(&second_tx).expect("decode unicast 2");
            assert_eq!(second_frame.frame_id, FrameId::SEND_UNICAST);
            drain_permit_events(&mut state);
            assert!(matches!(
                rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(state.engine.has_pending_permit_join());

            // At the exact 10s deadline, the queued permit must be expired and cancelled before
            // the engine advances and calls drive(), so no PERMIT_JOINING frame is ever emitted.
            if finish_via_response {
                let params = Response::SendUnicast {
                    status: Status::Success,
                    aps_sequence: 2,
                }
                .encode(version)
                .expect("encode unicast 2 rsp");
                let rsp = encode_response(
                    second_frame.sequence,
                    FrameId::SEND_UNICAST,
                    params,
                    FrameFormat::Extended,
                );
                state
                    .handle_inbound_frame(&rsp, t(10_000))
                    .expect("unicast 2 rsp");
            } else {
                state.handle_timeout(t(10_000));
            }
            drain_permit_events(&mut state);

            assert!(
                state.engine.poll_transmit().is_none(),
                "expired queued permit must not be dispatched (finish_via_response={finish_via_response})"
            );
            assert!(matches!(rx.try_recv(), Ok(Err(SdkError::Timeout(_)))));
            assert!(!state.engine.has_pending_permit_join());
            assert!(matches!(state.permit, PermitJoinWaiter::Idle));
        }
    }

    #[test]
    fn expired_in_flight_permit_holds_slot_until_retired() {
        let t = ZigbeeInstant::from_millis;
        let secs = PermitJoinSecs::new(60).expect("60s");

        // Run both late-completion outcomes: same-duration success and engine timeout failure.
        for succeed in [true, false] {
            let (mut state, _status_rx) = make_loop_state(t(0));
            let version = bring_engine_ready(&mut state.engine, t(0));

            enqueue_unicasts(&mut state.engine, 2, t(0));
            let (reply1, mut rx1) = oneshot::channel();
            handle_loop_command(
                LoopCommand::PermitJoin {
                    secs,
                    reply: reply1,
                },
                &mut state,
                t(0),
            );

            // Answer unicast 1 at 4s and unicast 2 at 8s so permit 1 dispatches at 8s
            // (engine deadline 13s, outliving the 10s caller reservation).
            for (at, aps_sequence) in [(4_000, 1u8), (8_000, 2u8)] {
                let tx = state.engine.poll_transmit().expect("unicast frame");
                let (frame, _) = EzspFrame::decode(&tx).expect("decode unicast");
                assert_eq!(frame.frame_id, FrameId::SEND_UNICAST);
                let params = Response::SendUnicast {
                    status: Status::Success,
                    aps_sequence,
                }
                .encode(version)
                .expect("encode unicast rsp");
                let rsp = encode_response(
                    frame.sequence,
                    FrameId::SEND_UNICAST,
                    params,
                    FrameFormat::Extended,
                );
                state.engine.handle_frame(&rsp, t(at)).expect("unicast rsp");
            }
            let permit1_tx = state.engine.poll_transmit().expect("permit 1 dispatched");
            let (permit1_frame, _) = EzspFrame::decode(&permit1_tx).expect("decode permit 1");
            assert_eq!(permit1_frame.frame_id, FrameId::PERMIT_JOINING);
            assert_eq!(state.engine.poll_timeout(), Some(t(13_000)));

            // At 10s the caller reservation expires, but permit 1 is still in flight.
            state.permit.expire(t(10_000), &mut state.engine);
            assert!(matches!(rx1.try_recv(), Ok(Err(SdkError::Timeout(_)))));
            assert!(matches!(state.permit, PermitJoinWaiter::Retiring { .. }));
            assert_eq!(state.permit.deadline(), None);

            // A newer same-duration request must be rejected as busy while permit 1 is retiring.
            let (reply2, mut rx2) = oneshot::channel();
            handle_loop_command(
                LoopCommand::PermitJoin {
                    secs,
                    reply: reply2,
                },
                &mut state,
                t(10_001),
            );
            assert!(matches!(
                rx2.try_recv(),
                Ok(Err(SdkError::Handler { ref code, .. })) if code == "busy"
            ));

            // Retire permit 1 via either late success or engine command timeout.
            let retired_at = if succeed {
                let ok = Response::Status(Status::Success)
                    .encode(version)
                    .expect("ok");
                let rsp = encode_response(
                    permit1_frame.sequence,
                    FrameId::PERMIT_JOINING,
                    ok,
                    FrameFormat::Extended,
                );
                state.engine.handle_frame(&rsp, t(12_000)).expect("rsp");
                t(12_000)
            } else {
                state.engine.handle_timeout(t(13_000));
                t(13_000)
            };
            drain_permit_events(&mut state);
            assert!(matches!(state.permit, PermitJoinWaiter::Idle));
            assert!(!state.engine.has_pending_permit_join());

            // A subsequent request is now accepted and stays pending until its own response.
            let (reply3, mut rx3) = oneshot::channel();
            handle_loop_command(
                LoopCommand::PermitJoin {
                    secs,
                    reply: reply3,
                },
                &mut state,
                retired_at,
            );
            assert!(matches!(
                rx3.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            let permit3_tx = state.engine.poll_transmit().expect("permit 3 dispatched");
            let (permit3_frame, _) = EzspFrame::decode(&permit3_tx).expect("decode permit 3");
            assert_eq!(permit3_frame.frame_id, FrameId::PERMIT_JOINING);
            assert_ne!(permit3_frame.sequence, permit1_frame.sequence);
        }

        // If a terminal event was dropped from the engine's event ring, Retiring clears to Idle
        // once the engine no longer reports a pending permit-join.
        let (mut state, _status_rx) = make_loop_state(t(0));
        state.permit = PermitJoinWaiter::Retiring { secs };
        state.permit.expire(t(100), &mut state.engine);
        assert!(matches!(state.permit, PermitJoinWaiter::Idle));
    }

    #[test]
    fn dropping_loop_state_publishes_stopped_unless_already_failed() {
        let (mut starting, status_rx) = make_loop_state(ZigbeeInstant::from_millis(0));
        let (reply, mut permit_rx) = oneshot::channel();
        starting.permit = PermitJoinWaiter::Awaiting {
            secs: PermitJoinSecs::CLOSED,
            reply,
            deadline: ZigbeeInstant::from_millis(10_000),
        };
        drop(starting);
        assert_eq!(*status_rx.borrow(), CoordinatorStatus::Stopped);
        assert!(matches!(
            permit_rx.try_recv(),
            Ok(Err(SdkError::Protocol(_)))
        ));

        let (mut failed, failed_rx) = make_loop_state(ZigbeeInstant::from_millis(0));
        let _ = failed.driver.step(DriverEvent::Fail("serial eof".to_string()));
        failed
            .status_tx
            .send_replace(CoordinatorStatus::Failed("serial eof".to_string()));
        drop(failed);
        assert_eq!(
            *failed_rx.borrow(),
            CoordinatorStatus::Failed("serial eof".to_string())
        );
    }

    #[tokio::test]
    async fn wait_network_up_returns_error_on_stopped_and_dropped_sender() {
        let vault = Arc::new(VaultStore::in_memory());
        let (a, _b) = tokio::io::duplex(256);
        let adapter = NativeZigbeeAdapter::new(
            NativeZigbeeConfig::new().with_initial_network(sample_network()),
            Arc::clone(&vault),
            a,
        )
        .expect("build adapter");
        let shared = adapter.shared();
        let setup = shared.take_setup().expect("setup");

        let (res, ()) = tokio::join!(shared.wait_network_up(), async {
            tokio::task::yield_now().await;
            setup.status_tx.send_replace(CoordinatorStatus::Stopped);
        });
        assert!(matches!(res, Err(SdkError::Protocol(_))));
        assert_eq!(shared.status(), CoordinatorStatus::Stopped);

        // Dropping the setup (and its status_tx) without publishing also wakes waiters.
        let (c, _d) = tokio::io::duplex(256);
        let adapter2 = NativeZigbeeAdapter::new(
            NativeZigbeeConfig::new().with_initial_network(sample_network()),
            vault,
            c,
        )
        .expect("build adapter");
        let shared2 = adapter2.shared();
        let setup2 = shared2.take_setup().expect("setup");
        let (res2, ()) = tokio::join!(shared2.wait_network_up(), async move {
            tokio::task::yield_now().await;
            drop(setup2);
        });
        assert!(matches!(res2, Err(SdkError::Protocol(_))));
    }
}
