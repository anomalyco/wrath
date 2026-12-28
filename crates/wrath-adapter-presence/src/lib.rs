//! `wrath-adapter-presence`: clean-room Multi-Source Presence & Zone Fusion Adapter.
//!
//! Fuses weighted GPS geofence signals (including HMAC-signed webhook pushes), Wi-Fi
//! association and BLE room occupancy into a retained `presence@1` Fact per tracked
//! person, plus a house-level `presence.house@1` / `occupancy@1` aggregate.
//!
//! Design highlights:
//! - Exponential staleness decay with per-source half-lives and a hard max age (capped at
//!   24 hours, so timestamp arithmetic can never overflow).
//! - Enter/leave hysteresis plus an away-confirmation dwell timer, so one GPS bounce or
//!   a sleeping phone never flips a person from home to away or into another zone.
//! - `clock.tick@1` driven re-evaluation through the SDK's `run_clock_poller`. The evaluation
//!   clock is monotonic: a backward tick or a rewound adapter clock can never resurrect an
//!   expired reading. Untrusted `observed_at` values are never used as "now".
//! - Provenance is never laundered: every emitted Fact is causally derived from the
//!   least-trusted trigger behind the fused state, so `wrath-core`'s monotonic taint
//!   survives ticks, and a `Manual` override is only accepted from a Human principal.
//! - Bounded state: at most [`fusion::MAX_TRACKED_PEOPLE`] people and
//!   [`fusion::MAX_SOURCES_PER_PERSON`] sources each; webhook bodies capped at 16 KiB, with a
//!   bounded replay cache, per-person secrets, concurrency and time limits.
//! - All untrusted input is validated before it touches the fusion engine; unknown person
//!   slugs are rejected and never mount new Things.

pub mod fusion;
pub mod geo;
pub mod schemas;
pub mod webhook;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use wrath_adapter_sdk::{
    run_clock_poller, AdapterApp, AdapterRuntime, HandlerResponse, OccupancyState, RequestContext,
    SdkError, SdkResult, ThingHandle, TypedSchema,
};
use wrath_adapter_sdk::wrath_core::{EgressRule, Event, Origin, Path, PathGlob, PrincipalKind};

pub use fusion::{
    origin_rank, FusionConfig, FusionConfigError, FusionEngine, FusionProvenance, FusionUpdate,
    HouseSnapshot, IngestRejection, MAX_AWAY_CONFIRM_DURATION, MAX_FUTURE_OBSERVED_AT_SECS,
    MAX_SOURCES_PER_PERSON, MAX_SOURCE_AGE, MAX_TRACKED_PEOPLE,
};
pub use geo::{haversine_distance_m, match_zone, ZoneConfig, ZoneError, MAX_ZONES};
pub use schemas::{
    house_presence, house_presence_schema, is_valid_person_slug, is_valid_presence_state,
    is_valid_zone_token, presence, presence_schema, presence_signal, presence_signal_schema,
    HousePresenceState, PresenceSignal, PresenceSourceContribution, PresenceSourceKind,
    PresenceState, SignalPayload, SignalValidationError,
};
pub use webhook::{
    sign_presence_webhook, WebhookSecret, MAX_REPLAY_ENTRIES, PRESENCE_SIGNATURE_HEADER,
    PRESENCE_TIMESTAMP_HEADER, PRESENCE_WEBHOOK_MAX_BODY_BYTES, PRESENCE_WEBHOOK_MAX_CONCURRENCY,
    PRESENCE_WEBHOOK_MAX_SKEW_SECS, PRESENCE_WEBHOOK_REPLAY_TTL_SECS,
    PRESENCE_WEBHOOK_REQUEST_TIMEOUT,
};

use schemas::PresenceSignal as Signal;

/// Base manifest secret handle for the signed presence webhook; one handle per person is
/// declared as `secret://presence/webhook/<person>`.
pub const WEBHOOK_SECRET_HANDLE: &str = "secret://presence/webhook";

/// Clock used for trusted evaluation time; injectable so tests stay deterministic.
pub type PresenceClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Configuration for the Presence Adapter.
#[derive(Clone)]
pub struct PresenceAdapterConfig {
    /// Adapter name and `/adapters/<name>` principal suffix.
    pub adapter_name: String,
    /// Owned prefix under which person Things and the house Thing are mounted.
    pub owned_prefix: String,
    /// Tracked person slugs; no other slug can ever receive a signal.
    pub people: Vec<String>,
    /// Fusion weights, zones, thresholds and dwell timers.
    pub fusion: FusionConfig,
    /// Path glob for `clock.tick@1` staleness evaluation; `None` disables re-evaluation.
    pub clock_glob: Option<String>,
    /// Optional local bind address for the signed GPS geofence webhook.
    pub webhook_bind: Option<SocketAddr>,
    /// Per-person HMAC-SHA256 secrets for the webhook. Values are redacted in `Debug`,
    /// zeroed on drop, and Alice's secret only ever authenticates Alice.
    pub webhook_secrets: BTreeMap<String, WebhookSecret>,
    /// Injectable adapter clock; defaults to [`Utc::now`] when `None`. Callers can never
    /// move time with a payload `observed_at`.
    pub clock: Option<PresenceClock>,
}

impl Default for PresenceAdapterConfig {
    fn default() -> Self {
        Self {
            adapter_name: "presence".to_string(),
            owned_prefix: "/presence".to_string(),
            people: Vec::new(),
            fusion: FusionConfig::default(),
            clock_glob: Some("/clock/**".to_string()),
            webhook_bind: None,
            webhook_secrets: BTreeMap::new(),
            clock: None,
        }
    }
}

impl fmt::Debug for PresenceAdapterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresenceAdapterConfig")
            .field("adapter_name", &self.adapter_name)
            .field("owned_prefix", &self.owned_prefix)
            .field("people", &self.people)
            .field("fusion", &self.fusion)
            .field("clock_glob", &self.clock_glob)
            .field("webhook_bind", &self.webhook_bind)
            .field(
                "webhook_secrets",
                &self.webhook_secrets.keys().collect::<Vec<&String>>(),
            )
            .field(
                "clock",
                &if self.clock.is_some() {
                    "<injected>"
                } else {
                    "<system>"
                },
            )
            .finish()
    }
}

impl PresenceAdapterConfig {
    /// Adds the webhook secret for one tracked person.
    pub fn with_webhook_person_secret(
        mut self,
        person: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Self {
        self.webhook_secrets
            .insert(person.into(), WebhookSecret::new(secret));
        self
    }

    /// Injects the adapter clock (tests use this to drive time deterministically).
    pub fn with_clock(mut self, clock: PresenceClock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Returns the trusted clock, defaulting to the system clock.
    pub fn resolved_clock(&self) -> PresenceClock {
        match &self.clock {
            Some(clock) => Arc::clone(clock),
            None => Arc::new(Utc::now),
        }
    }

    /// Validates names, person slugs, fusion parameters, clock glob and webhook secrecy.
    pub fn validate(&self) -> SdkResult<()> {
        if self.adapter_name.trim().is_empty()
            || self.adapter_name == "."
            || self.adapter_name == ".."
        {
            return Err(SdkError::handler(
                "invalid_config",
                "adapter_name must be a non-empty path segment",
            ));
        }
        Path::new(&self.owned_prefix)
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;

        for person in &self.people {
            if !is_valid_person_slug(person) {
                return Err(SdkError::handler(
                    "invalid_config",
                    "person slugs must match [a-z0-9_-]{1,32}",
                ));
            }
        }
        let unique: BTreeSet<&String> = self.people.iter().collect();
        if unique.len() > MAX_TRACKED_PEOPLE {
            return Err(SdkError::handler(
                "invalid_config",
                format!("at most {MAX_TRACKED_PEOPLE} people may be tracked"),
            ));
        }

        self.fusion
            .validate()
            .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;

        if let Some(glob) = &self.clock_glob {
            PathGlob::new(glob)
                .map_err(|err| SdkError::handler("invalid_config", err.to_string()))?;
        }

        if self.webhook_bind.is_some() && self.webhook_secrets.is_empty() {
            return Err(SdkError::handler(
                "invalid_config",
                "at least one per-person webhook secret is required when webhook_bind is configured",
            ));
        }
        for (person, secret) in &self.webhook_secrets {
            if !is_valid_person_slug(person) {
                return Err(SdkError::handler(
                    "invalid_config",
                    "webhook secret person slugs must match [a-z0-9_-]{1,32}",
                ));
            }
            if !self.people.iter().any(|tracked| tracked == person) {
                return Err(SdkError::handler(
                    "invalid_config",
                    "webhook secrets may only be configured for tracked people",
                ));
            }
            if !secret.is_valid_length() {
                return Err(SdkError::handler(
                    "invalid_config",
                    format!(
                        "webhook secrets must be {}..={} bytes",
                        WebhookSecret::MIN_LEN,
                        WebhookSecret::MAX_LEN
                    ),
                ));
            }
        }

        Ok(())
    }
}

/// Bounded inbox depth for the single-owner presence fusion task.
const PRESENCE_COMMAND_CAPACITY: usize = 64;

/// Generation-scoped lifecycle of the single-owner presence command inbox.
#[derive(Clone)]
enum InboxState {
    Idle,
    Starting {
        generation: u64,
        runtime_id: usize,
    },
    Running {
        generation: u64,
        runtime_id: usize,
        tx: mpsc::Sender<PresenceCommand>,
    },
    Stopped {
        generation: u64,
    },
}

impl InboxState {
    fn generation(&self) -> u64 {
        match self {
            Self::Idle => 0,
            Self::Starting { generation, .. }
            | Self::Running { generation, .. }
            | Self::Stopped { generation } => *generation,
        }
    }

    fn is_running(&self, expected: u64) -> bool {
        match self {
            Self::Running { generation, .. } => *generation == expected,
            Self::Idle | Self::Starting { .. } | Self::Stopped { .. } => false,
        }
    }
}

/// Stable identity for one live [`AdapterRuntime`] run generation.
///
/// Each `AdapterApp::run` allocates a fresh `Arc<AdapterContext>` shared by every clone of its
/// runtime; while any caller or owner from that run remains alive, its address cannot be reused.
fn runtime_id(rt: &AdapterRuntime) -> usize {
    std::ptr::from_ref(rt.ctx()) as usize
}

fn disconnected_error() -> SdkError {
    SdkError::Disconnected("presence fusion task is not running".to_string())
}

fn is_shutdown_signaled(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow() || shutdown.has_changed().is_err()
}

/// Serializes generation transitions against synchronous command execution and snapshot
/// publication across overlapping adapter runs.
///
/// Lock order is strictly `gate` -> `{shutdown, inbox_tx, snapshots_tx}`; external `watch`
/// readers (`PresenceHub`, `PresenceHandle`, `PresenceOwner::run`) never acquire `gate`.
struct PresenceLifecycle {
    // LOCK-JUSTIFICATION: synchronous SDK init/run/Drop hooks and command emission serialize generation handoff and snapshot publication across overlapping runs.
    gate: Mutex<()>,
    inbox_tx: watch::Sender<InboxState>,
    snapshots_tx: watch::Sender<Arc<FusionEngine>>,
}

impl PresenceLifecycle {
    fn new(
        initial_engine: FusionEngine,
    ) -> (
        Arc<Self>,
        watch::Receiver<InboxState>,
        watch::Receiver<Arc<FusionEngine>>,
    ) {
        let (inbox_tx, inbox_rx) = watch::channel(InboxState::Idle);
        let (snapshots_tx, snapshots_rx) = watch::channel(Arc::new(initial_engine));
        let lifecycle = Arc::new(Self {
            gate: Mutex::new(()),
            inbox_tx,
            snapshots_tx,
        });
        (lifecycle, inbox_rx, snapshots_rx)
    }

    fn subscribe_inbox(&self) -> watch::Receiver<InboxState> {
        self.inbox_tx.subscribe()
    }

    fn begin(&self, runtime_id: usize, shutdown: &watch::Receiver<bool>) -> Option<u64> {
        let _guard = self.gate.lock();
        if is_shutdown_signaled(shutdown) {
            return None;
        }
        let mut started = 0;
        self.inbox_tx.send_modify(|state| {
            let generation = state.generation().saturating_add(1);
            started = generation;
            *state = InboxState::Starting {
                generation,
                runtime_id,
            };
        });
        Some(started)
    }

    fn activate(
        &self,
        my_runtime_id: usize,
        shutdown: &watch::Receiver<bool>,
        tx: mpsc::Sender<PresenceCommand>,
    ) -> Option<(u64, FusionEngine)> {
        let _guard = self.gate.lock();
        let is_shutdown = is_shutdown_signaled(shutdown);
        let mut activated = None;
        self.inbox_tx.send_if_modified(|state| match state {
            InboxState::Starting {
                generation,
                runtime_id,
            } if *runtime_id == my_runtime_id => {
                let current = *generation;
                if is_shutdown {
                    *state = InboxState::Stopped {
                        generation: current,
                    };
                } else {
                    activated = Some(current);
                    *state = InboxState::Running {
                        generation: current,
                        runtime_id: my_runtime_id,
                        tx,
                    };
                }
                true
            }
            InboxState::Idle
            | InboxState::Starting { .. }
            | InboxState::Running { .. }
            | InboxState::Stopped { .. } => false,
        });
        activated.map(|generation| {
            let engine = self.snapshots_tx.borrow().as_ref().clone();
            (generation, engine)
        })
    }

    fn stop(&self, generation: u64) {
        let _guard = self.gate.lock();
        self.inbox_tx.send_if_modified(|state| match state {
            InboxState::Running {
                generation: active, ..
            } if *active == generation => {
                *state = InboxState::Stopped { generation };
                true
            }
            InboxState::Idle
            | InboxState::Starting { .. }
            | InboxState::Running { .. }
            | InboxState::Stopped { .. } => false,
        });
    }

    /// Runs one synchronous command and publishes its resulting snapshot atomically with respect
    /// to generation replacement. Returns `None` without calling `op` when `generation` is no
    /// longer the running owner.
    fn execute_and_publish<R>(
        &self,
        generation: u64,
        op: impl FnOnce() -> (R, Arc<FusionEngine>),
    ) -> Option<R> {
        let _guard = self.gate.lock();
        if !self.inbox_tx.borrow().is_running(generation) {
            return None;
        }
        let (result, snapshot) = op();
        self.snapshots_tx.send_replace(snapshot);
        Some(result)
    }
}

pub(crate) enum PresenceCommand {
    Ingest {
        person: String,
        signal: Signal,
        raw_now: DateTime<Utc>,
        parent: Option<Box<Event>>,
        origin: Origin,
        reply: oneshot::Sender<SdkResult<PresenceState>>,
    },
    Tick {
        tick_now: DateTime<Utc>,
        reply: oneshot::Sender<SdkResult<()>>,
    },
}

/// Cloneable handle sending serialized commands to the single-owner [`PresenceOwner`] task.
#[derive(Clone)]
pub(crate) struct PresenceHub {
    inbox: watch::Receiver<InboxState>,
    people: Arc<BTreeSet<String>>,
    clock: PresenceClock,
}

impl PresenceHub {
    /// Trusted current time from the injected clock.
    pub(crate) fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    async fn sender(&self, rt: &AdapterRuntime) -> SdkResult<mpsc::Sender<PresenceCommand>> {
        self.sender_for(runtime_id(rt), rt.shutdown()).await
    }

    async fn sender_for(
        &self,
        caller_runtime_id: usize,
        mut shutdown: watch::Receiver<bool>,
    ) -> SdkResult<mpsc::Sender<PresenceCommand>> {
        let mut inbox = self.inbox.clone();
        loop {
            if *shutdown.borrow_and_update() {
                return Err(disconnected_error());
            }
            let current = inbox.borrow_and_update().clone();
            match current {
                InboxState::Running { runtime_id, tx, .. }
                    if runtime_id == caller_runtime_id && !tx.is_closed() =>
                {
                    return Ok(tx);
                }
                InboxState::Starting { runtime_id, .. } if runtime_id == caller_runtime_id => {}
                InboxState::Idle
                | InboxState::Starting { .. }
                | InboxState::Running { .. }
                | InboxState::Stopped { .. } => return Err(disconnected_error()),
            }
            tokio::select! {
                changed = inbox.changed() => {
                    if changed.is_err() {
                        return Err(disconnected_error());
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Err(disconnected_error());
                    }
                }
            }
        }
    }

    /// Validates, stores and fuses one signal on the owner task, then emits `presence@1` and
    /// the house `occupancy@1` + `presence.house@1` aggregate when it changed.
    ///
    /// `raw_now` must come from the trusted adapter clock. `origin` is the authoritative
    /// [`Origin`] of the submitting principal and `parent` the causally triggering Event.
    pub(crate) async fn ingest_and_emit(
        &self,
        rt: &AdapterRuntime,
        person: &str,
        signal: Signal,
        raw_now: DateTime<Utc>,
        parent: Option<&Event>,
        origin: Origin,
    ) -> SdkResult<PresenceState> {
        if !self.people.contains(person) {
            return Err(SdkError::handler(
                "unknown_person",
                format!("person '{person}' is not tracked"),
            ));
        }
        let tx = self.sender(rt).await?;
        let (reply, reply_rx) = oneshot::channel();
        let cmd = PresenceCommand::Ingest {
            person: person.to_string(),
            signal,
            raw_now,
            parent: parent.cloned().map(Box::new),
            origin,
            reply,
        };
        tx.send(cmd).await.map_err(|_| {
            SdkError::Disconnected("presence fusion task is not running".to_string())
        })?;
        reply_rx.await.map_err(|_| {
            SdkError::Disconnected("presence fusion task stopped before replying".to_string())
        })?
    }

    /// Re-evaluates every person at `tick_now` on the owner task.
    pub(crate) async fn evaluate_all_and_emit(
        &self,
        rt: &AdapterRuntime,
        tick_now: DateTime<Utc>,
    ) -> SdkResult<()> {
        let tx = self.sender(rt).await?;
        let (reply, reply_rx) = oneshot::channel();
        tx.send(PresenceCommand::Tick { tick_now, reply })
            .await
            .map_err(|_| {
                SdkError::Disconnected("presence fusion task is not running".to_string())
            })?;
        reply_rx.await.map_err(|_| {
            SdkError::Disconnected("presence fusion task stopped before replying".to_string())
        })?
    }
}

/// Owned exclusively by one `on_run` `tokio::select!` task so fusion, fact emission,
/// house-aggregate deduplication and snapshot publication never interleave.
struct PresenceOwner {
    generation: u64,
    lifecycle: Arc<PresenceLifecycle>,
    engine: FusionEngine,
    last_emitted_house: Option<HousePresenceState>,
    base: String,
    people: Arc<BTreeSet<String>>,
    house_path: String,
}

impl Drop for PresenceOwner {
    fn drop(&mut self) {
        self.lifecycle.stop(self.generation);
    }
}

impl PresenceOwner {
    fn person_path(&self, person: &str) -> String {
        format!("{}/people/{person}", self.base)
    }

    fn handle_for(&self, rt: &AdapterRuntime, path: &str, person: &str) -> SdkResult<ThingHandle> {
        rt.thing(path).ok_or_else(|| {
            SdkError::handler(
                "thing_not_mounted",
                format!("no Thing mounted for person '{person}'"),
            )
        })
    }

    async fn run(
        mut self,
        rt: AdapterRuntime,
        mut commands: mpsc::Receiver<PresenceCommand>,
    ) -> SdkResult<()> {
        let mut shutdown = rt.shutdown();
        let mut inbox_rx = self.lifecycle.subscribe_inbox();
        loop {
            if *shutdown.borrow() || !inbox_rx.borrow().is_running(self.generation) {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                changed = inbox_rx.changed() => {
                    if changed.is_err() || !inbox_rx.borrow().is_running(self.generation) {
                        break;
                    }
                }
                maybe_cmd = commands.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    self.handle_command(&rt, cmd);
                }
            }
        }
        Ok(())
    }

    fn handle_command(&mut self, rt: &AdapterRuntime, cmd: PresenceCommand) {
        let lifecycle = Arc::clone(&self.lifecycle);
        let generation = self.generation;
        match cmd {
            PresenceCommand::Ingest {
                person,
                signal,
                raw_now,
                parent,
                origin,
                reply,
            } => {
                let result = lifecycle
                    .execute_and_publish(generation, || {
                        let outcome = self.ingest_and_emit(
                            rt,
                            &person,
                            &signal,
                            raw_now,
                            parent.as_deref(),
                            origin,
                        );
                        // Publish before replying even on rejection or emit failure, since
                        // `FusionEngine::ingest` advances the monotonic watermark first.
                        (outcome, Arc::new(self.engine.clone()))
                    })
                    .unwrap_or_else(|| Err(disconnected_error()));
                let _ = reply.send(result);
            }
            PresenceCommand::Tick { tick_now, reply } => {
                let result = lifecycle
                    .execute_and_publish(generation, || {
                        let outcome = self.evaluate_all_and_emit(rt, tick_now);
                        (outcome, Arc::new(self.engine.clone()))
                    })
                    .unwrap_or_else(|| Err(disconnected_error()));
                let _ = reply.send(result);
            }
        }
    }

    fn ingest_and_emit(
        &mut self,
        rt: &AdapterRuntime,
        person: &str,
        signal: &Signal,
        raw_now: DateTime<Utc>,
        parent: Option<&Event>,
        origin: Origin,
    ) -> SdkResult<PresenceState> {
        if !self.people.contains(person) {
            return Err(SdkError::handler(
                "unknown_person",
                format!("person '{person}' is not tracked"),
            ));
        }

        let update = self
            .engine
            .ingest(person, signal, raw_now, origin, parent)
            .map_err(rejection_to_sdk)?;
        let house = self.engine.house();
        let house_provenance = self.engine.house_provenance();

        let path = self.person_path(person);
        let handle = self.handle_for(rt, &path, person)?;
        emit_fact(&handle, &update.presence, parent, &update.provenance, rt)?;

        // M16: a house emit failure must never hide the person Fact that was just published,
        // and the attempt itself is always made (the tick path retries it).
        if let Err(err) = self.emit_house(
            rt,
            &house,
            update.presence.updated_at,
            parent,
            &house_provenance,
        ) {
            tracing::warn!(error = %err, "Could not publish who is home after a change");
        }

        Ok(update.presence)
    }

    fn evaluate_all_and_emit(
        &mut self,
        rt: &AdapterRuntime,
        tick_now: DateTime<Utc>,
    ) -> SdkResult<()> {
        let updates = self.engine.evaluate_all(tick_now);
        let house = self.engine.house();
        let house_provenance = self.engine.house_provenance();
        let evaluated_at = self.engine.last_eval_at().unwrap_or(tick_now);

        // Each tick publishes a fresh fused evaluation for every tracked person: the
        // staleness decay itself is a state update even when the discrete state holds.
        // M16: a failure for one person never aborts the remaining emits.
        for update in &updates {
            let path = self.person_path(&update.person);
            match self.handle_for(rt, &path, &update.person) {
                Ok(handle) => {
                    if let Err(err) =
                        emit_fact(&handle, &update.presence, None, &update.provenance, rt)
                    {
                        tracing::warn!(
                            person = %update.person,
                            error = %err,
                            "Could not publish a presence update"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        person = %update.person,
                        error = %err,
                        "A tracked person is not set up in the hub"
                    );
                }
            }
        }

        // M16: the house aggregate is always attempted, even after a per-person failure.
        if let Err(err) = self.emit_house(rt, &house, evaluated_at, None, &house_provenance) {
            tracing::warn!(error = %err, "Could not publish who is home");
        }

        Ok(())
    }

    fn emit_house(
        &mut self,
        rt: &AdapterRuntime,
        house: &HouseSnapshot,
        now: DateTime<Utc>,
        parent: Option<&Event>,
        provenance: &FusionProvenance,
    ) -> SdkResult<()> {
        let handle = rt
            .thing(&self.house_path)
            .ok_or_else(|| SdkError::handler("thing_not_mounted", "no house Thing mounted"))?;
        let payload = house.to_payload(now);
        emit_house_dedup(
            &mut self.last_emitted_house,
            payload,
            |occupancy| emit_fact(&handle, occupancy, parent, provenance, rt),
            |house_payload| emit_fact(&handle, house_payload, parent, provenance, rt),
        )
    }
}

fn same_house_aggregate(a: &HousePresenceState, b: &HousePresenceState) -> bool {
    a.occupied == b.occupied
        && a.home_count == b.home_count
        && a.tracked_count == b.tracked_count
        && a.occupants == b.occupants
}

fn emit_house_dedup(
    last_emitted: &mut Option<HousePresenceState>,
    payload: HousePresenceState,
    emit_occupancy: impl FnOnce(&OccupancyState) -> SdkResult<()>,
    emit_house: impl FnOnce(&HousePresenceState) -> SdkResult<()>,
) -> SdkResult<()> {
    // M16: the last successfully emitted aggregate is tracked so identical ticks are
    // free, and a failed emit is retried on the next evaluation.
    if last_emitted
        .as_ref()
        .is_some_and(|previous| same_house_aggregate(previous, &payload))
    {
        return Ok(());
    }

    let occupancy = OccupancyState {
        occupied: payload.occupied,
    };
    emit_occupancy(&occupancy)?;
    // Once `occupancy@1` is published, the cached aggregate no longer matches the bus until
    // `presence.house@1` also succeeds; invalidate it so returning to the prior state repairs
    // `occupancy@1` instead of being suppressed.
    *last_emitted = None;
    emit_house(&payload)?;
    *last_emitted = Some(payload);
    Ok(())
}

/// Maps an untrusted-signal rejection onto a structured handler error.
fn rejection_to_sdk(rejection: IngestRejection) -> SdkError {
    match rejection {
        IngestRejection::UnknownPerson => {
            SdkError::handler("unknown_person", "person is not tracked by this adapter")
        }
        IngestRejection::FutureObservedAt => SdkError::handler(
            "future_observed_at",
            "observed_at is more than 60 seconds ahead of the trusted clock",
        ),
        IngestRejection::ObservedAtTooOld => SdkError::handler(
            "stale_observed_at",
            "observed_at is older than the maximum source age",
        ),
        IngestRejection::OutOfOrderObservedAt => SdkError::handler(
            "out_of_order_observed_at",
            "observed_at is not newer than the stored reading for this source",
        ),
    }
}

/// Emits `payload` as a Fact, deriving it from the least-trusted trigger so `wrath-core`'s
/// monotonic provenance (taint flags and hop budget) is never laundered back down.
fn emit_fact<T: TypedSchema>(
    handle: &ThingHandle,
    payload: &T,
    request: Option<&Event>,
    provenance: &FusionProvenance,
    rt: &AdapterRuntime,
) -> SdkResult<()> {
    let own_origin = rt.ctx().manifest().principal_kind.origin();
    let parent = if provenance.is_tainted_beyond(own_origin) {
        provenance.trigger.as_ref().or(request)
    } else {
        request
    };

    match parent {
        Some(parent) => {
            handle.emit_typed_caused_by(parent, payload)?;
        }
        None => {
            handle.emit_typed(payload)?;
        }
    }
    Ok(())
}

async fn wait_for_shutdown(mut shutdown: watch::Receiver<bool>) -> SdkResult<()> {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
    Ok(())
}

fn normalized_base(prefix: &str) -> String {
    if prefix == "/" {
        String::new()
    } else {
        prefix.trim_end_matches('/').to_string()
    }
}

/// Handle returned when building the adapter with a webhook, letting tests inspect the
/// actual bound address when port `0` was requested, and read the current fusion state.
pub struct PresenceHandle {
    snapshots: watch::Receiver<Arc<FusionEngine>>,
    bound_addr: watch::Receiver<Option<SocketAddr>>,
    webhook_enabled: bool,
}

impl PresenceHandle {
    /// Returns the bound webhook address once the server has started.
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.borrow()
    }

    /// Waits up to five seconds for the webhook server to report its bound address.
    pub async fn wait_bound_addr(&self) -> SdkResult<SocketAddr> {
        if !self.webhook_enabled {
            return Err(SdkError::handler(
                "webhook_disabled",
                "no webhook bind address was configured",
            ));
        }
        let mut rx = self.bound_addr.clone();
        let wait = async {
            loop {
                let current = *rx.borrow();
                if let Some(addr) = current {
                    return Ok(addr);
                }
                if rx.changed().await.is_err() {
                    return Err(SdkError::Disconnected(
                        "presence webhook never reported a bound address".to_string(),
                    ));
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .map_err(|_| SdkError::Timeout("presence webhook bind timed out".to_string()))?
    }

    /// Returns the last fused state for `person`.
    pub fn presence(&self, person: &str) -> Option<PresenceState> {
        self.snapshots.borrow().presence(person)
    }

    /// Returns the house aggregate at the last evaluation.
    pub fn house(&self) -> HouseSnapshot {
        self.snapshots.borrow().house()
    }

    /// Returns the monotonic evaluation watermark, if the engine has evaluated at all.
    pub fn last_eval_at(&self) -> Option<DateTime<Utc>> {
        self.snapshots.borrow().last_eval_at()
    }
}

/// Builder entry point for the Presence Adapter.
pub struct PresenceAdapter;

impl PresenceAdapter {
    /// Builds the adapter, discarding the inspection handle.
    pub fn build(config: PresenceAdapterConfig) -> SdkResult<Arc<AdapterApp>> {
        Self::build_with_handle(config).map(|(app, _handle)| app)
    }

    /// Builds the adapter plus a [`PresenceHandle`] for bound-address and state inspection.
    pub fn build_with_handle(
        config: PresenceAdapterConfig,
    ) -> SdkResult<(Arc<AdapterApp>, PresenceHandle)> {
        config.validate()?;

        let people_vec: Vec<String> = config
            .people
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let initial_engine = FusionEngine::new(config.fusion.clone(), &people_vec)
            .map_err(|err| SdkError::handler("invalid_fusion_config", err.to_string()))?;

        let base = normalized_base(&config.owned_prefix);
        let house_path = format!("{base}/house");
        let people: Arc<BTreeSet<String>> = Arc::new(people_vec.iter().cloned().collect());
        let clock = config.resolved_clock();
        let (lifecycle, inbox_rx, snapshots_rx) = PresenceLifecycle::new(initial_engine);
        let hub = Arc::new(PresenceHub {
            inbox: inbox_rx,
            people: Arc::clone(&people),
            clock: Arc::clone(&clock),
        });

        let (bound_tx, bound_rx) = watch::channel(None);

        let mut builder = AdapterApp::builder(&config.adapter_name, &config.owned_prefix)?
            .version(env!("CARGO_PKG_VERSION"))
            .egress(EgressRule::None)
            .register_schema(schemas::presence_schema())
            .register_schema(schemas::presence_signal_schema())
            .register_schema(schemas::house_presence_schema())
            .register_schema(wrath_adapter_sdk::schemas::occupancy_schema())
            .emit_schema(schemas::presence())
            .emit_schema(schemas::house_presence())
            .emit_schema(wrath_adapter_sdk::schemas::occupancy());

        // H5: an adapter that ingests HTTP webhooks is untrusted by construction, exactly
        // like `wrath-adapter-http`, so nothing it emits can pass for adapter-authored data.
        if config.webhook_bind.is_some() {
            builder = builder.principal_kind(PrincipalKind::ExternalUntrusted);
        }
        // L19: only advertise the secret capability when a webhook is actually served.
        if config.webhook_bind.is_some() {
            for person in config.webhook_secrets.keys() {
                builder = builder.secret_direct_local(format!("{WEBHOOK_SECRET_HANDLE}/{person}"));
            }
        }
        if config.clock_glob.is_some() {
            builder = builder.allow_clock_ticks();
        }

        for person in &people_vec {
            let person_path = format!("{base}/people/{person}");
            builder = builder.mount_thing(
                &person_path,
                vec![schemas::presence()],
                vec![schemas::presence_signal()],
            )?;

            let handler_hub = Arc::clone(&hub);
            let handler_person = person.clone();
            builder = builder.on_request_typed::<Signal, _, _>(
                &person_path,
                move |req: RequestContext, signal: Signal| {
                    let hub = Arc::clone(&handler_hub);
                    let person = handler_person.clone();
                    async move {
                        signal
                            .validate()
                            .map_err(|err| SdkError::handler("invalid_signal", err.to_string()))?;

                        // H5: a manual override is an authoritative human statement; anything
                        // else (adapter, agent, externally tainted input) may not forge it.
                        let origin = req.event.provenance().origin;
                        if matches!(&signal.signal, SignalPayload::Manual { .. })
                            && origin != Origin::Human
                        {
                            return Err(SdkError::handler(
                                "forbidden_origin",
                                "manual presence override requires Human origin",
                            ));
                        }

                        let now = hub.now();
                        let presence = hub
                            .ingest_and_emit(
                                &req.runtime,
                                &person,
                                signal,
                                now,
                                Some(&req.event),
                                origin,
                            )
                            .await?;
                        HandlerResponse::typed(&presence)
                    }
                },
            )?;
        }

        builder = builder.mount_thing(
            &house_path,
            vec![
                wrath_adapter_sdk::schemas::occupancy(),
                schemas::house_presence(),
            ],
            Vec::new(),
        )?;

        let init_lifecycle = Arc::clone(&lifecycle);
        builder = builder.on_init(move |rt| {
            let lifecycle = Arc::clone(&init_lifecycle);
            async move {
                let shutdown = rt.shutdown();
                let _ = lifecycle.begin(runtime_id(&rt), &shutdown);
                Ok(())
            }
        });

        let owner_lifecycle = lifecycle;
        let owner_base = base;
        let owner_people = Arc::clone(&people);
        let owner_house_path = house_path;
        builder = builder.on_run(move |rt| {
            let (tx, rx) = mpsc::channel(PRESENCE_COMMAND_CAPACITY);
            let lifecycle = Arc::clone(&owner_lifecycle);
            let shutdown = rt.shutdown();
            let activated = lifecycle.activate(runtime_id(&rt), &shutdown, tx);
            let owner = activated.map(|(generation, engine)| PresenceOwner {
                generation,
                lifecycle,
                engine,
                last_emitted_house: None,
                base: owner_base.clone(),
                people: Arc::clone(&owner_people),
                house_path: owner_house_path.clone(),
            });
            async move {
                match owner {
                    Some(owner) => owner.run(rt, rx).await,
                    None => Ok(()),
                }
            }
        });

        let clock_hub = Arc::clone(&hub);
        let clock_glob = config.clock_glob.clone();
        builder = builder.on_run(move |rt| {
            let hub = Arc::clone(&clock_hub);
            let glob = clock_glob.clone();
            async move {
                let Some(glob) = glob else {
                    return wait_for_shutdown(rt.shutdown()).await;
                };
                let rt_for_ticks = rt.clone();
                run_clock_poller(&rt, glob, move |tick, _event| {
                    let hub = Arc::clone(&hub);
                    let rt = rt_for_ticks.clone();
                    async move { hub.evaluate_all_and_emit(&rt, tick.emitted_at).await }
                })
                .await
            }
        });

        let webhook_hub = Arc::clone(&hub);
        let webhook_secrets = config.webhook_secrets.clone();
        let webhook_bind = config.webhook_bind;
        let webhook_people = Arc::clone(&people);
        let webhook_clock = Arc::clone(&clock);
        let bound_tx_hook = bound_tx.clone();
        builder = builder.on_run(move |rt| {
            let hub = Arc::clone(&webhook_hub);
            let secrets = webhook_secrets.clone();
            let people = Arc::clone(&webhook_people);
            let clock = Arc::clone(&webhook_clock);
            let tx = bound_tx_hook.clone();
            async move {
                let Some(bind) = webhook_bind else {
                    return wait_for_shutdown(rt.shutdown()).await;
                };
                let listener = TcpListener::bind(bind).await.map_err(SdkError::from)?;
                let local = listener.local_addr().map_err(SdkError::from)?;
                let _ = tx.send(Some(local));

                let router =
                    webhook::build_presence_router(rt.clone(), hub, secrets, people, clock);
                let mut shutdown = rt.shutdown();
                axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        while !*shutdown.borrow() {
                            if shutdown.changed().await.is_err() {
                                break;
                            }
                        }
                    })
                    .await
                    .map_err(|err| {
                        SdkError::Protocol(format!("presence webhook server terminated: {err}"))
                    })
            }
        });

        let app = Arc::new(builder.build()?);
        let handle = PresenceHandle {
            snapshots: snapshots_rx,
            bound_addr: bound_rx,
            webhook_enabled: config.webhook_bind.is_some(),
        };
        Ok((app, handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn ts(sec: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, sec).unwrap()
    }

    fn house_state(occupants: &[&str], sec: u32) -> HousePresenceState {
        HousePresenceState {
            occupied: !occupants.is_empty(),
            home_count: occupants.len(),
            tracked_count: 2,
            occupants: occupants.iter().map(|name| (*name).to_string()).collect(),
            updated_at: ts(sec),
        }
    }

    #[test]
    fn partial_house_emission_invalidates_dedup_cache() {
        let mut last_emitted = None;
        let mut occ_emits = Vec::new();
        let mut house_emits = Vec::new();

        let state_a = house_state(&[], 1);
        emit_house_dedup(
            &mut last_emitted,
            state_a.clone(),
            |occ| {
                occ_emits.push(occ.occupied);
                Ok(())
            },
            |house| {
                house_emits.push(house.occupants.clone());
                Ok(())
            },
        )
        .expect("initial A succeeds");
        assert_eq!(occ_emits, vec![false]);
        assert_eq!(house_emits, vec![Vec::<String>::new()]);
        assert_eq!(last_emitted.as_ref(), Some(&state_a));

        // Identical aggregate with a newer timestamp is suppressed.
        emit_house_dedup(
            &mut last_emitted,
            house_state(&[], 2),
            |_| panic!("duplicate occupancy must be suppressed"),
            |_| panic!("duplicate house must be suppressed"),
        )
        .expect("duplicate A is skipped");

        // Failure on the first emit leaves A intact on the bus and in the cache.
        let state_b = house_state(&["alice"], 3);
        let first_err = emit_house_dedup(
            &mut last_emitted,
            state_b.clone(),
            |_| Err(SdkError::handler("publish_failed", "occupancy failed")),
            |_| panic!("house must not run after occupancy failure"),
        );
        assert!(first_err.is_err());
        assert_eq!(last_emitted.as_ref(), Some(&state_a));

        // Partial failure: occupancy B succeeds, house B fails -> cache must be cleared.
        let partial_err = emit_house_dedup(
            &mut last_emitted,
            state_b,
            |occ| {
                occ_emits.push(occ.occupied);
                Ok(())
            },
            |_| Err(SdkError::handler("publish_failed", "house failed")),
        );
        assert!(partial_err.is_err());
        assert_eq!(occ_emits, vec![false, true]);
        assert_eq!(house_emits.len(), 1);
        assert!(last_emitted.is_none());

        // Returning to A must re-publish both facts to repair occupancy.
        let state_a_again = house_state(&[], 4);
        emit_house_dedup(
            &mut last_emitted,
            state_a_again.clone(),
            |occ| {
                occ_emits.push(occ.occupied);
                Ok(())
            },
            |house| {
                house_emits.push(house.occupants.clone());
                Ok(())
            },
        )
        .expect("repair back to A succeeds");
        assert_eq!(occ_emits, vec![false, true, false]);
        assert_eq!(house_emits, vec![Vec::<String>::new(), Vec::<String>::new()]);
        assert_eq!(last_emitted.as_ref(), Some(&state_a_again));

        // Once repaired, A is deduplicated again.
        emit_house_dedup(
            &mut last_emitted,
            house_state(&[], 5),
            |_| panic!("repaired duplicate occupancy must be suppressed"),
            |_| panic!("repaired duplicate house must be suppressed"),
        )
        .expect("duplicate repaired A is skipped");
    }

    fn test_engine() -> FusionEngine {
        FusionEngine::new(FusionConfig::default(), &["alice".to_string()])
            .expect("default fusion config is valid")
    }

    fn manual_signal(state: &str, sec: u32) -> Signal {
        Signal {
            source_id: "manual_override".to_string(),
            observed_at: Some(ts(sec)),
            signal: SignalPayload::Manual {
                state: state.to_string(),
            },
        }
    }

    fn wifi_signal(connected: bool, sec: u32) -> Signal {
        Signal {
            source_id: "home_wifi".to_string(),
            observed_at: Some(ts(sec)),
            signal: SignalPayload::Wifi {
                connected,
                bssid: None,
                ssid: None,
            },
        }
    }

    #[tokio::test]
    async fn stale_generation_caller_cannot_submit_to_replacement_owner() {
        let (lifecycle, inbox_rx, _snapshots_rx) = PresenceLifecycle::new(test_engine());
        let hub = PresenceHub {
            inbox: inbox_rx,
            people: Arc::new(BTreeSet::from(["alice".to_string()])),
            clock: Arc::new(Utc::now),
        };
        let (_shutdown1_tx, shutdown1_rx) = watch::channel(false);
        let (shutdown2_tx, shutdown2_rx) = watch::channel(false);

        let (tx1, rx1) = mpsc::channel(4);
        assert_eq!(lifecycle.begin(101, &shutdown1_rx), Some(1));
        assert_eq!(
            lifecycle
                .activate(101, &shutdown1_rx, tx1)
                .map(|(generation, _)| generation),
            Some(1)
        );
        let got_tx1 = hub
            .sender_for(101, shutdown1_rx.clone())
            .await
            .expect("gen 1 caller reaches gen 1 owner");

        // Generation 2 begins while generation 1's shutdown flag is still false.
        assert_eq!(lifecycle.begin(202, &shutdown2_rx), Some(2));
        assert!(matches!(
            hub.sender_for(101, shutdown1_rx.clone()).await,
            Err(SdkError::Disconnected(_))
        ));

        // A generation 2 caller waits while its own generation is starting.
        let waiter_hub = hub.clone();
        let waiter_shutdown = shutdown2_rx.clone();
        let waiter = tokio::spawn(async move { waiter_hub.sender_for(202, waiter_shutdown).await });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        // Stale generation 1 cannot activate over or stop generation 2.
        let (stale_tx, _stale_rx) = mpsc::channel(4);
        assert!(lifecycle.activate(101, &shutdown1_rx, stale_tx).is_none());
        lifecycle.stop(1);

        let (tx2, mut rx2) = mpsc::channel(4);
        assert_eq!(
            lifecycle
                .activate(202, &shutdown2_rx, tx2)
                .map(|(generation, _)| generation),
            Some(2)
        );
        lifecycle.stop(1);

        let got_tx2 = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("gen 2 waiter should finish")
            .expect("gen 2 waiter should not panic")
            .expect("gen 2 caller reaches gen 2 owner");

        // Stale generation 1 caller still cannot obtain generation 2's sender.
        assert!(matches!(
            hub.sender_for(101, shutdown1_rx).await,
            Err(SdkError::Disconnected(_))
        ));

        // A previously acquired generation 1 sender cannot deliver into generation 2's inbox.
        drop(rx1);
        let (stale_reply, _stale_reply_rx) = oneshot::channel();
        assert!(got_tx1
            .send(PresenceCommand::Tick {
                tick_now: ts(1),
                reply: stale_reply,
            })
            .await
            .is_err());
        assert!(matches!(
            rx2.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        // Generation 2's sender delivers to generation 2's owner.
        let (reply, _reply_rx) = oneshot::channel();
        got_tx2
            .send(PresenceCommand::Tick {
                tick_now: ts(2),
                reply,
            })
            .await
            .expect("gen 2 send succeeds");
        assert!(matches!(
            rx2.recv().await,
            Some(PresenceCommand::Tick { tick_now, .. }) if tick_now == ts(2)
        ));

        // Shutdown rejects callers even before stop runs.
        let _ = shutdown2_tx.send(true);
        assert!(matches!(
            hub.sender_for(202, shutdown2_rx).await,
            Err(SdkError::Disconnected(_))
        ));

        // Stopping generation 2 transitions it to Stopped and rejects new lookups.
        let (_shutdown2_fresh_tx, shutdown2_fresh_rx) = watch::channel(false);
        lifecycle.stop(2);
        assert!(matches!(
            hub.sender_for(202, shutdown2_fresh_rx).await,
            Err(SdkError::Disconnected(_))
        ));
    }

    #[test]
    fn overlapping_restart_serializes_command_and_snapshot_publication() {
        use std::sync::mpsc::{channel, RecvTimeoutError};

        let (lifecycle, _inbox_rx, snapshots_rx) = PresenceLifecycle::new(test_engine());
        let (_shutdown1_tx, shutdown1_rx) = watch::channel(false);
        let (_shutdown2_tx, shutdown2_rx) = watch::channel(false);

        assert_eq!(lifecycle.begin(101, &shutdown1_rx), Some(1));
        let (tx1, _rx1) = mpsc::channel(4);
        let (gen1, mut engine1) = lifecycle
            .activate(101, &shutdown1_rx, tx1)
            .expect("gen 1 activates");
        assert_eq!(gen1, 1);

        // Pause generation 1 inside command execution, after mutating state (representing an
        // already-emitted update) and before snapshot publication.
        let (entered1_tx, entered1_rx) = channel();
        let (release1_tx, release1_rx) = channel();
        let lifecycle1 = Arc::clone(&lifecycle);
        let owner1 = std::thread::spawn(move || {
            let ran = lifecycle1.execute_and_publish(gen1, || {
                engine1
                    .ingest("alice", &manual_signal("home", 10), ts(10), Origin::Human, None)
                    .expect("gen 1 ingest succeeds");
                entered1_tx.send(()).expect("signal gen 1 entered");
                release1_rx.recv().expect("wait for release");
                ((), Arc::new(engine1.clone()))
            });
            (ran, engine1)
        });

        entered1_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("gen 1 enters command");

        // Replacement init must wait until generation 1 finishes publishing its snapshot.
        let (begin_started_tx, begin_started_rx) = channel();
        let (begin_done_tx, begin_done_rx) = channel();
        let lifecycle2 = Arc::clone(&lifecycle);
        let shutdown2_for_begin = shutdown2_rx.clone();
        let starter2 = std::thread::spawn(move || {
            begin_started_tx.send(()).expect("signal gen 2 begin start");
            let started = lifecycle2.begin(202, &shutdown2_for_begin);
            begin_done_tx.send(started).expect("report gen 2 begin");
        });

        begin_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("gen 2 starts begin");
        assert_eq!(
            begin_done_rx.recv_timeout(Duration::from_millis(30)),
            Err(RecvTimeoutError::Timeout)
        );
        assert_eq!(snapshots_rx.borrow().last_eval_at(), None);

        // Releasing generation 1 publishes its update before generation 2 replaces it.
        release1_tx.send(()).expect("release gen 1");
        let (gen1_ran, stale_engine1) = owner1.join().expect("gen 1 thread completes");
        assert_eq!(gen1_ran, Some(()));
        assert_eq!(
            begin_done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("gen 2 begin finishes"),
            Some(2)
        );
        starter2.join().expect("gen 2 starter completes");

        // Generation 2 inherits generation 1's reading, watermark and replay protection.
        let (tx2, _rx2) = mpsc::channel(4);
        let (gen2, mut engine2) = lifecycle
            .activate(202, &shutdown2_rx, tx2)
            .expect("gen 2 activates");
        assert_eq!(gen2, 2);
        assert_eq!(engine2.last_eval_at(), Some(ts(10)));
        assert_eq!(
            engine2.presence("alice").as_ref().map(|p| p.state.as_str()),
            Some("home")
        );
        assert_eq!(
            engine2
                .ingest("alice", &manual_signal("home", 10), ts(12), Origin::Human, None)
                .err(),
            Some(IngestRejection::OutOfOrderObservedAt)
        );

        // Pause generation 2 while publishing a newer snapshot, and queue a stale generation 1
        // command behind it; generation 1 must never execute or overwrite generation 2's snapshot.
        let (entered2_tx, entered2_rx) = channel();
        let (release2_tx, release2_rx) = channel();
        let lifecycle2 = Arc::clone(&lifecycle);
        let owner2 = std::thread::spawn(move || {
            lifecycle2.execute_and_publish(gen2, || {
                engine2
                    .ingest("alice", &manual_signal("home", 20), ts(20), Origin::Human, None)
                    .expect("gen 2 manual ingest succeeds");
                engine2
                    .ingest("alice", &wifi_signal(true, 20), ts(20), Origin::Adapter, None)
                    .expect("gen 2 wifi ingest succeeds");
                entered2_tx.send(()).expect("signal gen 2 entered");
                release2_rx.recv().expect("wait for gen 2 release");
                ((), Arc::new(engine2.clone()))
            })
        });

        entered2_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("gen 2 enters command");

        let (stale_started_tx, stale_started_rx) = channel();
        let (stale_done_tx, stale_done_rx) = channel();
        let lifecycle_stale = Arc::clone(&lifecycle);
        let stale_owner = std::thread::spawn(move || {
            stale_started_tx.send(()).expect("signal stale start");
            let mut stale_ran = false;
            let outcome = lifecycle_stale.execute_and_publish(gen1, || {
                stale_ran = true;
                ((), Arc::new(stale_engine1.clone()))
            });
            stale_done_tx
                .send((outcome, stale_ran))
                .expect("report stale outcome");
        });

        stale_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("stale owner starts");
        assert_eq!(
            stale_done_rx.recv_timeout(Duration::from_millis(30)),
            Err(RecvTimeoutError::Timeout)
        );

        release2_tx.send(()).expect("release gen 2");
        assert_eq!(owner2.join().expect("gen 2 completes"), Some(()));
        assert_eq!(
            stale_done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("stale owner finishes"),
            (None, false)
        );
        stale_owner.join().expect("stale thread completes");

        // Newer snapshot and replay protection remain intact, and stale stop is a no-op.
        lifecycle.stop(gen1);
        let mut published = snapshots_rx.borrow().as_ref().clone();
        assert_eq!(published.last_eval_at(), Some(ts(20)));
        assert_eq!(
            published.presence("alice").map(|p| p.sources.len()),
            Some(2)
        );
        assert_eq!(
            published
                .ingest("alice", &manual_signal("home", 20), ts(25), Origin::Human, None)
                .err(),
            Some(IngestRejection::OutOfOrderObservedAt)
        );
        assert!(lifecycle.subscribe_inbox().borrow().is_running(gen2));
    }

    #[tokio::test]
    async fn delayed_stale_init_cannot_displace_replacement_generation() {
        use std::sync::mpsc::{channel, RecvTimeoutError};

        let (lifecycle, inbox_rx, snapshots_rx) = PresenceLifecycle::new(test_engine());
        let hub = PresenceHub {
            inbox: inbox_rx,
            people: Arc::new(BTreeSet::from(["alice".to_string()])),
            clock: Arc::new(Utc::now),
        };
        let (shutdown1_tx, shutdown1_rx) = watch::channel(false);
        let (_shutdown2_tx, shutdown2_rx) = watch::channel(false);

        // Run 1 passes the SDK's pre-hook shutdown check, then gets preempted across stop/restart.
        assert!(!*shutdown1_rx.borrow());
        shutdown1_tx.send(true).expect("signal run 1 shutdown");

        assert_eq!(lifecycle.begin(202, &shutdown2_rx), Some(1));
        let (tx2, mut rx2) = mpsc::channel(4);
        let (gen2, mut engine2) = lifecycle
            .activate(202, &shutdown2_rx, tx2)
            .expect("run 2 activates");
        assert_eq!(gen2, 1);

        // Delayed run 1 init and run must not displace the live replacement.
        assert_eq!(lifecycle.begin(101, &shutdown1_rx), None);
        let (tx1, _rx1) = mpsc::channel(4);
        assert!(lifecycle.activate(101, &shutdown1_rx, tx1).is_none());

        // A closed shutdown channel is also treated as shut down.
        let (shutdown_closed_tx, shutdown_closed_rx) = watch::channel(false);
        drop(shutdown_closed_tx);
        assert_eq!(lifecycle.begin(303, &shutdown_closed_rx), None);

        let got_tx2 = hub
            .sender_for(202, shutdown2_rx.clone())
            .await
            .expect("run 2 remains live");
        let (reply, _reply_rx) = oneshot::channel();
        got_tx2
            .send(PresenceCommand::Tick {
                tick_now: ts(5),
                reply,
            })
            .await
            .expect("run 2 receives command");
        assert!(matches!(
            rx2.recv().await,
            Some(PresenceCommand::Tick { tick_now, .. }) if tick_now == ts(5)
        ));

        // A stale init that blocks on the gate while its shutdown flag is still false must
        // observe shutdown once it acquires the gate instead of replacing the live owner.
        let (shutdown4_tx, shutdown4_rx) = watch::channel(false);
        let (entered_tx, entered_rx) = channel();
        let (release_tx, release_rx) = channel();
        let lifecycle2 = Arc::clone(&lifecycle);
        let owner2 = std::thread::spawn(move || {
            lifecycle2.execute_and_publish(gen2, || {
                engine2
                    .ingest("alice", &manual_signal("home", 15), ts(15), Origin::Human, None)
                    .expect("run 2 ingest succeeds");
                entered_tx.send(()).expect("signal run 2 entered");
                release_rx.recv().expect("wait for run 2 release");
                ((), Arc::new(engine2.clone()))
            })
        });

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("run 2 enters command");

        let (begin_started_tx, begin_started_rx) = channel();
        let (begin_done_tx, begin_done_rx) = channel();
        let lifecycle4 = Arc::clone(&lifecycle);
        let shutdown4_for_begin = shutdown4_rx.clone();
        let stale_init = std::thread::spawn(move || {
            begin_started_tx.send(()).expect("signal stale init start");
            let started = lifecycle4.begin(404, &shutdown4_for_begin);
            begin_done_tx.send(started).expect("report stale init");
        });

        begin_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("stale init starts");
        assert_eq!(
            begin_done_rx.recv_timeout(Duration::from_millis(30)),
            Err(RecvTimeoutError::Timeout)
        );

        shutdown4_tx.send(true).expect("signal run 4 shutdown");
        release_tx.send(()).expect("release run 2");
        assert_eq!(owner2.join().expect("run 2 completes"), Some(()));
        assert_eq!(snapshots_rx.borrow().last_eval_at(), Some(ts(15)));
        assert_eq!(
            begin_done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("stale init finishes"),
            None
        );
        stale_init.join().expect("stale init thread completes");
        assert!(hub.sender_for(202, shutdown2_rx).await.is_ok());

        // A generation shut down between begin and activate transitions to Stopped instead of
        // activating or leaving callers waiting in Starting.
        let (shutdown5_tx, shutdown5_rx) = watch::channel(false);
        assert_eq!(lifecycle.begin(505, &shutdown5_rx), Some(2));
        shutdown5_tx.send(true).expect("signal run 5 shutdown");
        let (tx5, _rx5) = mpsc::channel(4);
        assert!(lifecycle.activate(505, &shutdown5_rx, tx5).is_none());
        let (_fresh_tx, fresh_rx) = watch::channel(false);
        assert!(matches!(
            hub.sender_for(505, fresh_rx).await,
            Err(SdkError::Disconnected(_))
        ));
    }
}
