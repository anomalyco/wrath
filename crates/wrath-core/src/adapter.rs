//! Adapter primitive, public AdapterContext, Supervisor, capability-checked
//! PrincipalSession for gateway adapters, and clean-room functional Flow helper.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use chrono::Utc;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::bus::{EventBus, RequestMode, Subscription};
use crate::error::{CoreError, ManifestError};
use crate::event::{BusId, Event, EventId, GrantApprovalPayload, GrantAskPayload, Provenance};
use crate::grant::{
    validate_sandbox_capabilities, BusAction, Grant, GrantCheck, GrantDecision, GrantEffect,
    GrantEpoch, GrantTarget, PrincipalId, PrincipalKind, SandboxCapability, StreamCapabilityToken,
};
use crate::path::{Path, ReplacementResult, ThingId, ThingRecord};
use crate::route::{DeliveryClass, Route, RouteFilter};
use crate::schema::{SafetyClass, Schema, SchemaName, SchemaPattern, SubscriberClass};

mod flow;
mod lifecycle;

pub use flow::{wait_for_shutdown, Flow, FlowReducer};
pub use lifecycle::ExitWaitError;
pub(crate) use lifecycle::LaunchId;
use lifecycle::{step_entry, ExitSignal, LaunchEffect, LaunchEvent, LaunchOutcome, LaunchReject, ShutdownEffect, StopFact, SupervisedEntry};

/// What a person reads when an adapter stopped because its own code panicked.
///
/// The same words the adapter SDK uses for a panic it catches itself, so the hub reads both
/// the same way.
pub const ADAPTER_PANIC_REASON: &str = "It stopped because of a fault in its own code. The hub starts it again on its own; if this keeps happening, report it with the hub's log";

/// Separates [`ADAPTER_PANIC_REASON`] from the panic's own words in a failure.
const PANIC_DETAIL_SEPARATOR: &str = "\nWhat went wrong: ";

/// The message a panic carried, or a stand-in when it carried none.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "no message".to_string()
    }
}

/// The failure an adapter stops with after a panic with `message`.
fn panic_failure(message: &str) -> CoreError {
    CoreError::Adapter(format!("{ADAPTER_PANIC_REASON}{PANIC_DETAIL_SEPARATOR}{message}"))
}

/// Lifecycle status of a supervised adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AdapterStatus {
    /// Retained for wire and schema compatibility; `Supervisor` starts launches in `Running`.
    Starting,
    Running,
    Stopped,
    Failed { message: String },
}

/// Public health summary for an adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AdapterHealth {
    pub adapter: String,
    pub principal: PrincipalId,
    pub status: AdapterStatus,
}

/// Declarative manifest every adapter ships before starting.
///
/// Validated against the Exfiltration Triangle invariant, CIDR restrictions,
/// and principal kind rules before any adapter may run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AdapterManifest {
    pub name: String,
    pub version: String,
    pub principal: PrincipalId,
    /// Authoritative principal kind for bus-stamped provenance (cannot be `Human` for adapters, C3/C4).
    #[serde(default)]
    pub principal_kind: PrincipalKind,
    #[serde(default)]
    pub subscriber_class: SubscriberClass,
    pub owned_prefix: Path,
    #[serde(default)]
    pub is_policy_adapter: bool,
    #[serde(default)]
    pub schemas_emitted: Vec<SchemaName>,
    #[serde(default)]
    pub schemas_accepted: Vec<SchemaName>,
    #[serde(default)]
    pub bus_grants: Vec<Grant>,
    #[serde(default)]
    pub sandbox: Vec<SandboxCapability>,
}

/// An immutable snapshot checked at the host boundary. No mutable access
/// or deserialization can invalidate its sandbox or principal constraints.
///
/// ```compile_fail
/// fn elevate(mut manifest: wrath_core::adapter::ValidatedManifest) {
///     manifest.principal_kind = wrath_core::PrincipalKind::Human;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedManifest(AdapterManifest);

impl std::ops::Deref for ValidatedManifest {
    type Target = AdapterManifest;

    fn deref(&self) -> &AdapterManifest {
        &self.0
    }
}

impl AdapterManifest {
    pub fn validate_into(mut self) -> Result<ValidatedManifest, ManifestError> {
        self.validate()?;
        if self.principal_kind == PrincipalKind::LlmAgent {
            self.subscriber_class = SubscriberClass::Agent;
        }
        Ok(ValidatedManifest(self))
    }

    /// Validates manifest metadata, principal kind, and off-bus sandbox capabilities.
    pub fn validate(&self) -> Result<(), ManifestError> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(ManifestError::EmptyName);
        }
        if name == "."
            || name == ".."
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(ManifestError::Invalid(format!(
                "adapter name '{name}' must be a single valid path segment"
            )));
        }
        if self.version.trim().is_empty() {
            return Err(ManifestError::EmptyVersion);
        }
        // C3/C4: Adapters can never self-declare PrincipalKind::Human.
        if self.principal_kind == PrincipalKind::Human {
            return Err(ManifestError::Invalid(
                "adapters cannot declare principal_kind = Human".to_string(),
            ));
        }
        validate_sandbox_capabilities(&self.sandbox)?;
        Ok(())
    }
}

/// Public Adapter trait implemented identically by built-in and third-party adapters.
#[async_trait]
pub trait Adapter: Send + Sync + 'static {
    fn manifest(&self) -> &AdapterManifest;

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError>;
}

/// Handle returned when the `Supervisor` starts an adapter.
#[derive(Debug, Clone)]
pub struct AdapterHandle {
    pub principal: PrincipalId,
    pub effective_sandbox: Vec<SandboxCapability>,
    pub effective_subscriber_class: SubscriberClass,
    pub effective_principal_kind: PrincipalKind,
    exited: watch::Receiver<Option<ExitSignal>>,
}

impl AdapterHandle {
    /// Resolves once this launch's task has returned and the supervisor has processed its exit.
    ///
    /// Returns [`ExitWaitError::MonitorClosed`] if the monitor task stopped before reporting exit,
    /// or [`ExitWaitError::SupervisorDropped`] if the supervisor was already dropped.
    pub async fn wait_for_exit(&self) -> Result<(), ExitWaitError> {
        flow::wait_for_exit(self.exited.clone()).await
    }
}

/// Capability-checked public context handed to every adapter.
///
/// Built-in adapters (including the HTTP/SSE server and policy adapters) compile strictly
/// against this API with zero private hooks.
///
/// Cloning is a reference-count bump: the manifest is shared behind an `Arc` because
/// adapters clone this context on every request dispatch and every spawned task, and a
/// by-value manifest would deep-copy every declared grant and sandbox capability each time.
#[derive(Clone)]
pub struct AdapterContext {
    manifest: Arc<ValidatedManifest>,
    bus: Arc<EventBus>,
    supervisor: Weak<Supervisor>,
    /// The launch this context belongs to; a stopped or replaced launch loses authority.
    launch: LaunchId,
    /// Signaled or closed when this launch ends, cancelling in-flight requests.
    shutdown: watch::Receiver<bool>,
    /// Told of every Thing mounted through this context (see [`AdapterContext::with_mount_hook`]).
    mount_hook: Option<MountHook>,
}

/// Called with the context, the Thing and its path right after a Thing is mounted.
pub type MountHook = Arc<dyn Fn(&AdapterContext, ThingId, &Path) + Send + Sync>;

impl AdapterContext {
    /// This context, telling `hook` of every Thing mounted through it or any of its clones.
    ///
    /// For the host, which wraps an adapter to add to what it does when it mounts a Thing (for
    /// example publishing the name a person gave the Thing) without the adapter's own code
    /// knowing. The hook runs as this adapter, with nothing more than its access.
    pub fn with_mount_hook(&self, hook: MountHook) -> Self {
        Self {
            mount_hook: Some(hook),
            ..self.clone()
        }
    }

    pub fn bus_id(&self) -> &BusId {
        self.bus.bus_id()
    }

    /// Whether the host trusts `principal` like its owner: the hub's own principal, or one the
    /// host gave `CriticalRule::Owner`. Read-only; only the host can change the answer.
    pub fn acts_as_owner(&self, principal: &PrincipalId) -> bool {
        self.bus.grants().acts_as_owner(principal)
    }

    /// Whether the host set `principal` to ask a person first on Critical Things
    /// (`CriticalRule::AskFirst`). Read-only; only the host can change the answer.
    pub fn asks_first(&self, principal: &PrincipalId) -> bool {
        self.bus.grants().critical_rule(principal) == Some(crate::grant::CriticalRule::AskFirst)
    }

    /// Whether an ordinary command will wait for approval. A deputy's
    /// requester is derived from the causal parent, as in live dispatch.
    pub fn would_ask(&self, mut event: Event, for_caller: bool) -> bool {
        event.emitter = self.principal().clone();
        self.bus.would_ask(event, for_caller)
    }

    /// Whether the state the hub holds for the Thing at `path` is the Thing's own word: its
    /// reports show every change handed to it (decision 0013).
    /// `false` for a path that names no Thing. Read-only.
    pub fn change_settled(&self, path: &Path) -> bool {
        self.bus
            .paths()
            .resolve(path)
            .is_some_and(|thing_id| self.bus.change_settled(thing_id))
    }

    /// Whether a request on `schema` meets the host's rules for Critical Things: the schema is
    /// registered as `SafetyClass::Critical`, or it is one of the kinds the host protects
    /// whatever their safety class ([`crate::GrantTable::set_protected_kinds`]). Read-only.
    pub fn is_protected_schema(&self, schema: &SchemaName) -> bool {
        self.bus.grants().is_protected_kind(schema)
            || self
                .bus
                .schemas()
                .get_arc(schema)
                .is_some_and(|desc| desc.safety == crate::schema::SafetyClass::Critical)
    }

    pub fn manifest(&self) -> &ValidatedManifest {
        &self.manifest
    }

    pub fn principal(&self) -> &PrincipalId {
        &self.manifest.principal
    }

    /// Number of adapters currently running under the supervisor.
    pub fn running_adapter_count(&self) -> usize {
        self.supervisor
            .upgrade()
            .map(|sup| sup.running_count())
            .unwrap_or(0)
    }

    fn stopped_error(&self) -> CoreError {
        CoreError::Denied(format!(
            "adapter '{}' has stopped and can no longer act",
            self.principal()
        ))
    }

    /// Runs `op` under the supervisor's read guard only while this exact launch is still live,
    /// so a stopped or replaced generation can never act under a restarted launch's grants.
    fn with_live_launch<T>(&self, op: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
        let Some(supervisor) = self.supervisor.upgrade() else {
            return Err(self.stopped_error());
        };
        let entries = supervisor.entries.read();
        if !entries.get(self.principal()).is_some_and(|e| e.is_live_launch(self.launch)) {
            return Err(self.stopped_error());
        }
        op()
    }

    /// Keep the launch current through a mount change, so stop cannot race retirement.
    fn change_mount<T>(&self, path: &Path, change: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
        if !path.is_under(&self.manifest.owned_prefix) {
            return Err(CoreError::Denied(format!(
                "path '{path}' is outside adapter owned_prefix '{}'", self.manifest.owned_prefix
            )));
        }
        self.with_live_launch(change)
    }

    /// After an authoritative full listing, retire devices this launch did not claim.
    /// Never call this after a partial listing, timeout or discovery scan.
    pub fn inventory_complete(&self) -> usize {
        self.with_live_launch(|| {
            let removed = self.bus.paths().unmount_unclaimed_owned_by(self.principal());
            Ok(self.bus.evict_unmounted(removed).len())
        })
        .unwrap_or(0)
    }

    /// Claims or refreshes a primary Thing under this adapter's owned prefix (H2).
    pub fn register_thing(
        &self,
        path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> Result<ThingId, CoreError> {
        let thing = self.change_mount(&path, || {
            self.bus.paths().register_owned(
                path.clone(), schemas_emitted, schemas_accepted, self.principal().clone(),
            )
        })?;
        if let Some(hook) = &self.mount_hook {
            hook(self, thing, &path);
        }
        Ok(thing)
    }

    /// Mounts an alias path for `thing_id`, enforcing `BusAction::Mount` on BOTH source and destination.
    pub fn mount_alias(&self, thing_id: ThingId, destination: Path) -> Result<(), CoreError> {
        self.with_live_launch(|| {
            self.bus.mount_alias_as(&self.manifest.principal, thing_id, destination)
        })
    }

    /// Moves a mounted path from `from` to `to`, keeping the exact same `ThingId`
    /// and enforcing `BusAction::Mount` on BOTH `from` and `to`.
    pub fn rename_path(&self, from: &Path, to: Path) -> Result<ThingId, CoreError> {
        self.with_live_launch(|| self.bus.rename_path_as(&self.manifest.principal, from, to))
    }

    /// Unmounts `path`, a mount under this adapter's `owned_prefix` of a Thing this adapter
    /// registered. Once the Thing has no mount left, its retained state is dropped, so a
    /// later subscriber is never replayed a value for something that is gone.
    pub fn unmount_owned(&self, path: &Path) -> Result<ThingId, CoreError> {
        self.change_mount(path, || self.bus.unmount_owned_path(self.principal(), path))
    }

    /// Unmounts `path` (if mounted) and durably forgets its remembered identity under one launch
    /// guard, so stopping the adapter cannot split unmount from forget. Drops retained state once
    /// the Thing has no mount left.
    pub fn evict_owned(&self, path: &Path) -> Result<(), CoreError> {
        self.change_mount(path, || {
            if let Some(thing_id) = self.bus.paths().evict_owned_path(path, self.principal())? {
                self.bus.evict_retained_for_thing(thing_id);
            }
            Ok(())
        })
    }

    /// Explicitly replaces the backing hardware at `path`, a mount under this adapter's
    /// `owned_prefix` of a Thing this adapter registered, minting a brand-new `ThingId`
    /// so old grants pinned to the previous identity never transfer (ADR 0023).
    pub fn replace_hardware(&self, path: &Path) -> Result<ReplacementResult, CoreError> {
        let result = self.change_mount(path, || {
            self.bus.paths().replace_owned_hardware(path, self.principal())
        })?;
        self.bus.evict_retained_for_thing(result.previous_id);
        Ok(result)
    }

    /// Replaces the backing hardware at `path` like [`Self::replace_hardware`] while atomically
    /// setting the replacement Thing's declared schemas, preserving any live aliases.
    pub fn replace_hardware_schemas(
        &self,
        path: &Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
    ) -> Result<ReplacementResult, CoreError> {
        let result = self.change_mount(path, || {
            self.bus.paths().replace_owned_hardware_schemas(
                path, self.principal(), schemas_emitted, schemas_accepted,
            )
        })?;
        self.bus.evict_retained_for_thing(result.previous_id);
        if let Some(hook) = &self.mount_hook {
            hook(self, result.new_id, path);
        }
        Ok(result)
    }

    /// Registers a versioned schema descriptor in the core registry, gated by
    /// `BusAction::RegisterSchema` (C5).
    pub fn register_schema(&self, schema: Schema) -> Result<(), CoreError> {
        self.with_live_launch(|| self.bus.register_schema_as(&self.manifest.principal, schema))
    }

    /// Emits an event stamped with this adapter's principal identity.
    pub fn emit(&self, mut event: Event) -> Result<EventId, CoreError> {
        event.emitter = self.manifest.principal.clone();
        self.with_live_launch(|| self.bus.emit(event))
    }

    /// Only a local adapter can attest a physical action on a Thing it owns.
    /// Ordinary emits, sessions and federated events never use this entry point.
    pub fn report_physical_control(&self, mut event: Event) -> Result<EventId, CoreError> {
        event.emitter = self.manifest.principal.clone();
        self.with_live_launch(|| self.bus.report(event, true))
    }

    /// Publish one lifecycle Fact for this launch and its final value immediately
    /// before grant revocation. Both emissions go through normal bus checks.
    pub fn emit_lifecycle(
        &self,
        thing: ThingId,
        path: Path,
        schema: SchemaName,
        running: serde_json::Value,
        stopped: serde_json::Value,
    ) -> Result<EventId, CoreError> {
        let supervisor = self.supervisor.upgrade().ok_or_else(|| self.stopped_error())?;
        let mut entries = supervisor.entries.write();
        let Some(entry) = entries.get(self.principal()) else {
            return Err(self.stopped_error());
        };
        if !entry.is_live_launch(self.launch) {
            return Err(self.stopped_error());
        }
        if entry.has_stop_fact() {
            return Err(CoreError::Adapter("Lifecycle Fact already registered".into()));
        }
        // Emit through `self.bus` directly: `self.emit` would re-acquire `entries.read()`.
        let id = self.bus.emit(Event::fact(
            thing, path.clone(), schema.clone(), running,
            self.principal().clone(), self.manifest.principal_kind.origin(),
        ))?;
        let event = LaunchEvent::RegisterStopFact {
            launch: self.launch,
            fact: StopFact { thing, path, schema, value: stopped },
        };
        match step_entry(&mut entries, self.principal(), event) {
            Some(Ok(effects)) => {
                let mut deferred = Vec::new();
                apply_launch_effects(&self.bus, effects, &mut deferred);
                drop(entries);
                run_deferred_shutdowns(deferred);
                Ok(id)
            }
            Some(Err(LaunchReject::StopFactAlreadyRegistered)) => {
                Err(CoreError::Adapter("Lifecycle Fact already registered".into()))
            }
            Some(Err(LaunchReject::StaleLaunch | LaunchReject::AlreadyFinished)) | None => {
                Err(self.stopped_error())
            }
        }
    }

    /// Polls each synchronous segment of `submit_request` under `with_live_launch` so neither
    /// initial enqueue nor post-approval dispatch can race a stop/restart, dropping the read
    /// guard before returning `Poll::Pending` (never held across `.await`), and cancels on stop.
    async fn submit_live(
        &self,
        mut event: Event,
        mode: RequestMode<'_>,
    ) -> Result<crate::bus::Submission, CoreError> {
        event.emitter = self.manifest.principal.clone();
        let mut shutdown = self.shutdown.clone();
        let mut fut = std::pin::pin!(self.bus.submit_request(event, mode));
        let guarded = std::future::poll_fn(|cx| {
            match self.with_live_launch(|| Ok(std::future::Future::poll(fut.as_mut(), cx))) {
                Ok(poll) => poll,
                Err(err) => std::task::Poll::Ready(Err(err)),
            }
        });
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => Err(self.stopped_error()),
            result = guarded => result,
        }
    }

    /// Submits a correlated request event stamped with this adapter's principal identity.
    pub async fn request(&self, event: Event) -> Result<Event, CoreError> {
        self.submit_live(event, RequestMode::Direct).await.map(|r| r.outcome)
    }

    /// Submits a request for the one who asked this adapter: `event` must follow (`caused_by`)
    /// from a request this adapter was handed to answer, and is decided as that person's own
    /// request, with this adapter's access as a ceiling. Only adapters the host trusts with it
    /// may (decision 0008, [`EventBus::request_for_caller`]).
    pub async fn request_for_caller(&self, event: Event) -> Result<Event, CoreError> {
        self.submit_live(event, RequestMode::ForCaller).await.map(|r| r.outcome)
    }

    /// Return the exact policy decision when a deputy's command is refused.
    pub async fn submit_for_caller(&self, event: Event) -> Result<crate::bus::Submission, CoreError> {
        self.submit_live(event, RequestMode::ForCaller).await
    }

    /// Preview a command on behalf of the verified causal caller.
    pub fn preview_for_caller(&self, mut event: Event) -> Result<crate::safety::ActuationPlan, CoreError> {
        event.emitter = self.manifest.principal.clone();
        self.with_live_launch(|| self.bus.preview_step(event, true, None))
    }

    /// Preview a composite command without charging or sending any of its steps.
    pub fn preview_batch(&self, cause: &Event, schema: SchemaName, payload: serde_json::Value, steps: &[Event])
        -> Result<crate::safety::BatchPlan, CoreError> {
        self.with_live_launch(|| self.bus.preview_batch(self.principal(), cause, schema, payload, steps))
    }

    /// Subscribes to events matching `filter` as an active request handler using this
    /// adapter's fixed principal and `SubscriberClass`.
    pub fn subscribe(&self, filter: RouteFilter, delivery: DeliveryClass) -> Subscription {
        self.with_live_launch(|| {
            let route = Route::new(self.manifest.principal.clone(), self.manifest.subscriber_class, filter, delivery);
            Ok(self.bus.subscribe_owned(route, Some(self.launch)))
        })
        .unwrap_or_else(|_| Subscription::closed(delivery))
    }

    /// Subscribes to events matching `filter` as a passive observer (never counts as a
    /// request handler / owner, M4).
    pub fn subscribe_observer(&self, filter: RouteFilter, delivery: DeliveryClass) -> Subscription {
        self.with_live_launch(|| {
            let route = Route::observer(self.manifest.principal.clone(), self.manifest.subscriber_class, filter, delivery);
            Ok(self.bus.subscribe_owned(route, Some(self.launch)))
        })
        .unwrap_or_else(|_| Subscription::closed(delivery))
    }

    /// Authenticated grant addition for registered policy adapters (M2).
    ///
    /// Derives `issued_by` strictly from `self.principal()` (never trusts caller-supplied
    /// `grant.issued_by`) and enforces policy self-elevation prevention.
    pub fn add_grant(&self, grant: Grant) -> Result<Uuid, CoreError> {
        self.with_live_launch(|| {
            self.ensure_policy_authority()?;
            self.bus.grants().add_grant_as(&self.manifest.principal, grant)
        })
    }

    /// Authenticated grant revocation for registered policy adapters (M2).
    pub fn revoke_grant(&self, grant_id: Uuid) -> Result<GrantEpoch, CoreError> {
        self.with_live_launch(|| {
            self.ensure_policy_authority()?;
            self.bus.grants().revoke_grant(grant_id, &self.manifest.principal)
        })
    }

    /// Authenticated revoking `Deny` insertion for registered policy adapters (M2).
    pub fn add_revoking_deny(&self, mut deny_grant: Grant) -> Result<GrantEpoch, CoreError> {
        self.with_live_launch(|| {
            self.ensure_policy_authority()?;
            deny_grant.issued_by = self.manifest.principal.clone();
            deny_grant.effect = GrantEffect::Deny;
            self.bus.grants().add_revoking_deny(deny_grant)
        })
    }

    /// Authenticated revocation of all grants for a principal (M2).
    pub fn revoke_all_for_principal(
        &self,
        principal: &PrincipalId,
    ) -> Result<GrantEpoch, CoreError> {
        self.with_live_launch(|| {
            self.ensure_policy_authority()?;
            self.bus.grants().revoke_all_for_principal(principal, &self.manifest.principal)
        })
    }

    fn ensure_policy_authority(&self) -> Result<(), CoreError> {
        if self.manifest.principal.is_root()
            || (self.manifest.is_policy_adapter
                && self
                    .bus
                    .grants()
                    .is_policy_principal(&self.manifest.principal))
        {
            Ok(())
        } else {
            Err(CoreError::Denied(format!(
                "adapter '{}' is not a registered policy adapter",
                self.manifest.principal
            )))
        }
    }

    /// Spawns a child adapter whose principal is strictly derived as `<parent>/<child_name>`
    /// and whose effective grants are strictly `effective(parent) ∩ child_manifest` (C2, H1).
    pub fn spawn_child(&self, child: Arc<dyn Adapter>) -> Result<AdapterHandle, CoreError> {
        let sup = self.supervisor.upgrade().ok_or_else(|| self.stopped_error())?;
        sup.spawn_child_adapter_for_launch(&self.manifest.principal, Some(self.launch), child)
    }

    /// Mints a short-lived `StreamCapabilityToken` for this adapter's principal.
    pub fn mint_stream_token(
        &self,
        target: GrantTarget,
        schema: SchemaPattern,
        ttl_secs: u64,
    ) -> Result<StreamCapabilityToken, CoreError> {
        self.with_live_launch(|| {
            self.bus.grants().mint_stream_token(&self.manifest.principal, target, schema, ttl_secs)
        })
    }

    /// Verifies a `StreamCapabilityToken`'s HMAC signature, TTL, and live `GrantEpoch`.
    pub fn verify_stream_token(&self, token: &StreamCapabilityToken) -> Result<(), CoreError> {
        self.bus.grants().verify_stream_token(token)
    }

    /// Opens a capability-checked `PrincipalSession` for an authenticated client presenting
    /// a valid `StreamCapabilityToken`.
    ///
    /// Gateway adapters (HTTP/SSE, MCP, CLI) use this public method so every remote client
    /// is enforced as a first-class principal without private core hooks.
    pub fn open_session(
        &self,
        token: &StreamCapabilityToken,
    ) -> Result<PrincipalSession, CoreError> {
        self.bus.grants().verify_stream_token(token)?;
        Ok(PrincipalSession {
            token: token.clone(),
            bus: Arc::clone(&self.bus),
        })
    }
}

/// A single-use, principal-bound component of a change to one or more Things.
pub struct UndoTarget {
    session: PrincipalSession,
    point: crate::safety::StateSnapshot,
}

#[derive(Debug, thiserror::Error)]
pub enum UndoFailure {
    #[error("the Thing changed")]
    Modified,
    #[error("the restore was not confirmed")]
    Unconfirmed,
}

impl UndoTarget {
    pub fn id(&self) -> ThingId {
        self.point.expected_post.thing_id
    }

    /// Every setting compares and reserves under the bus's dispatch guard.
    /// Only the exact previous restore's own report can advance that anchor.
    pub async fn restore(self) -> Result<Event, UndoFailure> {
        use UndoFailure::{Modified, Unconfirmed};
        let mut expected = self.point.expected_post;
        let mut answer = None;
        for setting in self.point.settings {
            if self.session.resolve_path(&self.point.path) != Some(expected.thing_id) {
                return Err(Modified);
            }
            let command = Event::request(expected.thing_id, self.point.path.clone(), setting.schema,
                setting.restore, 5_000, self.session.principal().clone(), crate::Origin::Adapter);
            let id = command.id;
            let event = self.session.bind_request(command).map_err(|_| Unconfirmed)?;
            let mode = RequestMode::Restore { expected, expires_at_ms:self.point.expires_at_ms };
            let result = self.session.bus.submit_request(event, mode).await.map_err(|_| Unconfirmed)?;
            if let Some(refused) = result.refused {
                return Err(if refused.plan.revision != expected { Modified } else { Unconfirmed });
            }
            if !matches!(result.outcome.kind, crate::EventKind::Response { .. })
                || crate::answer::Refusal::of(&result.outcome.payload).is_some() {
                return Err(Unconfirmed);
            }
            expected = self.session.bus.confirmed_revision(self.session.principal(), id).ok_or(Unconfirmed)?;
            answer = Some(result.outcome);
        }
        answer.ok_or(Unconfirmed)
    }
}

/// Authenticated, epoch-bound, scope-enforced session for a remote or client principal.
///
/// Every action re-verifies the token's live `GrantEpoch` AND its `(target, schema)` scope (M8),
/// so revoking a grant immediately rejects subsequent calls and notifies active streams.
#[derive(Clone)]
pub struct PrincipalSession {
    token: StreamCapabilityToken,
    bus: Arc<EventBus>,
}

/// Scoped invalidation, separate from telemetry: changing protection is not
/// a physical report, a revision change or an event that can trigger a flow.
pub struct PolicyChanges {
    session: PrincipalSession,
    changes: tokio::sync::broadcast::Receiver<ThingId>,
}

impl PolicyChanges {
    /// None means a gap: discard the projection and load it again.
    pub async fn next_visible(&mut self) -> Option<ThingId> {
        loop {
            let id = self.changes.recv().await.ok()?;
            let Some(record) = self.session.thing_record(id) else { continue };
            if self.session.verify_not_revoked().is_ok()
                && self.session.visible(&record, &SchemaName::parse("state@1").ok()?) {
                return Some(id);
            }
        }
    }
}

impl PrincipalSession {
    pub fn watch_policy(&self) -> PolicyChanges {
        PolicyChanges { session: self.clone(), changes: self.bus.policy_changes.subscribe() }
    }

    pub fn principal(&self) -> &PrincipalId {
        &self.token.principal
    }

    pub fn grant_epoch(&self) -> GrantEpoch {
        self.token.grant_epoch
    }

    /// Verifies the session token is still valid and its `GrantEpoch` has not been revoked.
    pub fn verify_active(&self) -> Result<(), CoreError> {
        self.bus.grants().verify_stream_token(&self.token)
    }

    /// Verifies this session's grants have NOT been revoked, ignoring the capability token's TTL.
    ///
    /// Long-lived streams (SSE, MCP, CLI) call this on every frame: the token was already
    /// TTL-validated when the stream attached, so only a live `GrantEpoch` change — i.e. an
    /// actual revocation of *this* principal's grants — may terminate an established stream.
    /// An unrelated principal's grant change never touches this epoch.
    pub fn verify_not_revoked(&self) -> Result<(), CoreError> {
        self.bus.grants().verify_stream_token_live(&self.token)
    }

    /// Watches `GrantEpoch` changes for this session's principal so active SSE/stream
    /// connections terminate the instant a grant is revoked.
    pub fn watch_epoch(&self) -> watch::Receiver<GrantEpoch> {
        self.bus.grants().watch_epoch(&self.token.principal)
    }

    /// Resolves a path to its currently mounted `ThingId`.
    pub fn resolve_path(&self, path: &Path) -> Option<ThingId> {
        self.bus.paths().resolve(path)
    }

    /// The record of the Thing `thing_id`, if registered: what it reports and takes, so the
    /// caller can tell what kind of Thing it is. Read-only.
    pub fn thing_record(&self, thing_id: ThingId) -> Option<ThingRecord> {
        self.bus.paths().get(thing_id)
    }

    /// Whether this Thing has a live claim.
    pub fn is_claimed(&self, id: ThingId) -> bool {
        self.bus.is_claimed(id)
    }

    /// Emits an event as this session's authenticated principal, enforcing token scope (M8).
    pub fn emit(&self, mut event: Event) -> Result<EventId, CoreError> {
        let resolved_id = self
            .bus
            .paths()
            .resolve(&event.path)
            .ok_or_else(|| CoreError::PathNotFound(event.path.to_string()))?;
        self.bus.grants().verify_stream_token_for(
            &self.token,
            resolved_id,
            &event.path,
            &event.schema,
        )?;
        event.thing_id = resolved_id;
        event.emitter = self.token.principal.clone();
        self.bus.emit(event)
    }

    pub fn is_household_agent(&self) -> bool {
        let role = crate::household::PrincipalRole::Agent;
        self.household_role().ok().flatten() == Some(role)
            && self.classification().is_ok_and(|meta| {
                meta == (role.principal_kind(), role.subscriber_class(), Some(role.critical_rule()))
            })
    }

    pub fn household_role(&self) -> Result<Option<crate::household::PrincipalRole>, CoreError> {
        self.verify_active()?;
        Ok(self.bus.grants().household_role(self.principal()))
    }

    /// Current registration, never inferred from a name or a grant.
    pub fn classification(&self) -> Result<(PrincipalKind, SubscriberClass, Option<crate::CriticalRule>), CoreError> {
        self.verify_active()?;
        let grants = self.bus.grants();
        let (kind, class) = grants.principal_meta(self.principal());
        Ok((kind, class.ok_or_else(|| CoreError::Denied("unregistered principal".into()))?,
            grants.critical_rule(self.principal())))
    }

    fn bind_request(&self, mut event: Event) -> Result<Event, CoreError> {
        let resolved_id = self
            .bus
            .paths()
            .resolve(&event.path)
            .ok_or_else(|| CoreError::PathNotFound(event.path.to_string()))?;
        self.bus.grants().verify_stream_token_for(
            &self.token,
            resolved_id,
            &event.path,
            &event.schema,
        )?;
        if event.thing_id != resolved_id {
            return Err(CoreError::Denied("Thing identity changed before submission".into()));
        }
        event.emitter = self.token.principal.clone();
        Ok(event)
    }

    /// The exact signed scope, including Thing-pinned capability tokens.
    pub fn scope_filter(&self) -> RouteFilter {
        RouteFilter::new(self.token.target.clone(), self.token.schema.clone())
    }

    /// Ordinary telemetry may be outside a narrow token. A secondary reading
    /// must never reveal a protected Thing whose defining schemas are hidden.
    fn visible(&self, record: &ThingRecord, fallback: &SchemaName) -> bool {
        self.readable(record, fallback) && record.schemas_emitted.iter().chain(&record.schemas_accepted)
            .all(|schema| self.bus.schema_hazard(schema) != crate::safety::HazardClass::Critical
                || self.receives(record, schema))
    }

    fn readable(&self, record: &ThingRecord, fallback: &SchemaName) -> bool {
        if record.schemas_emitted.is_empty() {
            self.receives(record, fallback)
        } else {
            record.schemas_emitted.iter().any(|schema| self.receives(record, schema))
        }
    }

    /// Policy for visible sensors too, even when they accept no commands.
    pub fn thing_safety(&self, id: ThingId)
        -> Option<(crate::safety::HazardClass, Option<crate::safety::HumanOverrideLease>)> {
        let record = self.thing_record(id)?;
        self.verify_active().ok()?;
        if !self.visible(&record, &SchemaName::parse("state@1").ok()?) {
            return None;
        }
        Some(self.bus.thing_safety(&record))
    }

    /// Preview only visible Things. A grant to request is not permission to
    /// inspect a Thing's bounds, revision or human activity.
    pub fn preview(&self, event: Event) -> Result<crate::safety::ActuationPlan, CoreError> {
        let event = self.bind_request(event)?;
        let record = self.thing_record(event.thing_id)
            .ok_or_else(|| CoreError::ThingNotFound(event.thing_id.to_string()))?;
        if !self.visible(&record, &event.schema) {
            return Err(CoreError::Denied("this Thing is not visible".into()));
        }
        self.bus.preview(event)
    }

    /// Suspend the exact change for an owner. This never sends an Allow directly.
    pub async fn request_approval(&self, event: Event, reason: crate::safety::ApprovalReason) -> Result<Event, CoreError> {
        self.bus.submit_request(self.bind_request(event)?, RequestMode::Approval(reason.into_string(), &self.token)).await.map(|result| result.outcome)
    }

    /// An answer alone never confirms a change. A retry can observe a later report.
    pub fn change_receipt(&self, request: EventId) -> Result<Option<crate::safety::ChangeReceipt>, CoreError> {
        self.verify_active()?;
        Ok(self.bus.receipt(&self.token, request))
    }

    pub fn undo_handle(&self, request: EventId) -> Result<Option<crate::safety::UndoHandle>, CoreError> {
        Ok(match self.change_receipt(request)? {
            Some(crate::safety::ChangeReceipt::Confirmed { undo_token, .. }) => Some(undo_token),
            _ => None,
        })
    }

    /// Claim an entire receipt exactly once. Each target is independently
    /// executable, with its original session, identity and revision sealed in.
    pub fn take_undo(&self, handle: crate::safety::UndoHandle) -> Result<Vec<UndoTarget>, CoreError> {
        self.verify_active()?;
        let points = self.bus.take_snapshot(&self.token, handle)
            .ok_or_else(|| CoreError::Denied("undo expired or not found".into()))?;
        Ok(points.into_iter().map(|point| UndoTarget { session:self.clone(), point }).collect())
    }

    /// Restore one Thing and return its answer.
    pub async fn undo(&self, handle: crate::safety::UndoHandle) -> Result<Event, CoreError> {
        let mut targets = self.take_undo(handle)?;
        if targets.len() != 1 {
            return Err(CoreError::Denied("Use a batch for this change".into()));
        }
        targets.remove(0).restore().await.map_err(|err| CoreError::Denied(err.to_string()))
    }

    /// Compare the full identity and revision again at the dispatch boundary.
    pub async fn compare_and_request(&self, event: Event, expected: crate::safety::StateRevision) -> Result<Event, CoreError> {
        self.bus.submit_request(self.bind_request(event)?, RequestMode::Compare(expected)).await.map(|result| result.outcome)
    }

    pub async fn request(&self, event: Event) -> Result<Event, CoreError> {
        self.submit(event).await.map(|result| result.outcome)
    }

    /// Return refusal details only within the same read scope as a preview.
    pub async fn submit(&self, event: Event) -> Result<crate::bus::Submission, CoreError> {
        let event = self.bind_request(event)?;
        let id = event.thing_id;
        let schema = event.schema.clone();
        let mut result = self.bus.submit_request(event, RequestMode::Direct).await?;
        if result.refused.is_some() && (self.verify_active().is_err()
            || !self.thing_record(id).is_some_and(|record| self.visible(&record, &schema)))
        {
            result.refused = None;
        }
        Ok(result)
    }

    /// Subscribes to matching events as a passive observer using this principal's
    /// fixed `SubscriberClass` (C5) and enforcing token `(target, schema)` scope (M8).
    pub fn subscribe(
        &self,
        filter: RouteFilter,
        delivery: DeliveryClass,
    ) -> Result<Subscription, CoreError> {
        self.verify_active()?;
        if !self.token.allows_filter(&filter, self.bus.paths()) {
            return Err(CoreError::Denied(
                "capability token scope does not cover requested subscription filter".to_string(),
            ));
        }
        let subscriber_class = self.bus.grants().subscriber_class(&self.token.principal);
        let route = Route::observer(
            self.token.principal.clone(),
            subscriber_class,
            filter,
            delivery,
        );
        Ok(self.bus.subscribe(route))
    }

    /// Lists registered Thing paths visible to this principal's active `Receive` grants
    /// and within this capability token's `(target, schema)` scope (M8).
    pub fn list_paths(&self) -> Result<Vec<ThingRecord>, CoreError> {
        self.verify_active()?;
        let fallback_schema = SchemaName::parse("state@1").expect("static schema valid");
        let mut visible = Vec::new();
        for rec in self.bus.paths().list() {
            if self.readable(&rec, &fallback_schema) {
                visible.push(rec);
            }
        }
        Ok(visible)
    }

    /// Read a recorded row only at its original, still-mounted identity and exact path.
    /// System payloads have a separate live projection and are never raw replay inputs.
    pub fn may_replay(&self, event: &Event) -> bool {
        if event.path.as_str() == "/system" || event.path.as_str().starts_with("/system/")
            || self.verify_active().is_err()
            || !self.token.allows_event(event.thing_id, &event.path, &event.schema)
            || self.resolve_path(&event.path) != Some(event.thing_id)
        {
            return false;
        }
        let Some(schema) = self.bus.schemas().get_arc(&event.schema) else { return false };
        !schema.ephemeral && crate::kernel::decide_receive(
            self.bus.grants().as_ref(), self.principal(), self.bus.grants().subscriber_class(self.principal()),
            event, Utc::now(), &schema, self.bus.paths().mounted_at(event.thing_id, &event.path),
        )
    }

    /// Whether this session may receive `schema` from the Thing `rec`, at any of its paths:
    /// its token's scope and its principal's live `Receive` grants both allow it. `false` for a
    /// session no longer active.
    pub fn may_receive(&self, rec: &ThingRecord, schema: &SchemaName) -> bool {
        self.verify_active().is_ok() && self.receives(rec, schema)
    }

    /// Unlike directory visibility, recorded state and proposed targets must be
    /// readable at the precise path the routine names, not at a different alias.
    pub fn may_receive_at(&self, path: &Path, schema: &SchemaName) -> bool {
        let Some(rec) = self.resolve_path(path).and_then(|id| self.thing_record(id)) else {return false};
        self.verify_active().is_ok()
            && (rec.schemas_emitted.contains(schema) || rec.schemas_accepted.contains(schema))
            && self.bus.schemas().get_arc(schema).is_some_and(|s| !s.ephemeral)
            && self.receives_at(&rec, schema, std::iter::once(path))
    }

    fn receives(&self, rec: &ThingRecord, schema: &SchemaName) -> bool {
        self.receives_at(rec, schema, std::iter::once(&rec.primary_path).chain(rec.aliases.iter()))
    }

    fn receives_at<'a>(&self, rec:&ThingRecord, schema:&SchemaName, mut paths:impl Iterator<Item=&'a Path>) -> bool {
        let now = Utc::now();
        let grants = self.bus.grants();
        let (principal_kind, registered_class) = grants.principal_meta(&self.token.principal);
        let subscriber_class = registered_class.unwrap_or(SubscriberClass::Standard);
        let origin = principal_kind.origin();
        // One registry lookup per schema instead of two, and no descriptor clone.
        let (schema_ephemeral, schema_safety) = match self.bus.schemas().get_arc(schema) {
            Some(desc) => (desc.ephemeral, desc.safety),
            None => (false, SafetyClass::Standard),
        };
        paths.any(|p| {
            if !self.token.allows_event(rec.thing_id, p, schema) {
                return false;
            }
            let check = GrantCheck {
                principal: &self.token.principal,
                subscriber_class,
                action: BusAction::Receive,
                thing_id: rec.thing_id,
                path: p,
                schema,
                schema_ephemeral,
                schema_safety,
                thing_mounted_at: rec.mount_timestamps.get(p.as_str()).copied(),
                provenance: Provenance::from_origin(origin),
                hop_count: 1,
                now,
            };
            matches!(grants.evaluate(&check), GrantDecision::Allow { .. })
        })
    }

    /// Lists schemas matched by this principal's active non-Deny grants and token scope (M8).
    pub fn list_schemas(&self) -> Result<Vec<Schema>, CoreError> {
        self.verify_active()?;
        let my_grants = self.bus.grants().list_for_principal(&self.token.principal);
        let all_schemas = self.bus.schemas().list();
        let filtered = all_schemas
            .into_iter()
            .filter(|schema| {
                self.token.schema.matches(&schema.name)
                    && my_grants
                        .iter()
                        .any(|g| g.effect != GrantEffect::Deny && g.schema.matches(&schema.name))
            })
            .collect();
        Ok(filtered)
    }

    /// Lists this principal's own active grants.
    pub fn list_grants(&self) -> Result<Vec<Grant>, CoreError> {
        self.verify_active()?;
        Ok(self.bus.grants().list_for_principal(&self.token.principal))
    }

    /// Looks up a pending `Ask` payload by `approval_id`.
    pub fn pending_ask(&self, approval_id: Uuid) -> Result<Option<GrantAskPayload>, CoreError> {
        self.verify_active()?;
        Ok(self.bus.pending_ask(approval_id))
    }

    /// The payload of the request held by approval `approval_id`, while it is held and only
    /// when this session's scope covers the Thing it targets: exactly what a person would
    /// allow.
    pub fn pending_ask_payload(&self, approval_id: Uuid) -> Result<Option<serde_json::Value>, CoreError> {
        self.verify_active()?;
        let Some(ask) = self.bus.pending_ask(approval_id) else {
            return Ok(None);
        };
        if !self.token.allows_event(ask.thing_id, &ask.path, &ask.schema) {
            return Ok(None);
        }
        Ok(self.bus.pending_ask_payload(approval_id))
    }

    /// Submits a human approval or denial bound to `(approval_id, correlation_id, payload_hash, expires_at)` (C3, M8).
    pub fn submit_approval(
        &self,
        approval_id: Uuid,
        correlation_id: crate::CorrelationId,
        payload_hash: String,
        expires_at: chrono::DateTime<Utc>,
        decision: crate::safety::ApprovalDecision,
    ) -> Result<EventId, CoreError> {
        use crate::safety::{ApprovalDecision, ApprovalReason};

        self.verify_active()?;
        let ask = self
            .bus
            .pending_ask(approval_id)
            .ok_or(CoreError::ApprovalNotFound(approval_id))?;
        if !self
            .token
            .allows_event(ask.thing_id, &ask.path, &ask.schema)
        {
            return Err(CoreError::Denied(format!(
                "capability token scope does not cover approval target '{}' ({})",
                ask.path, ask.schema
            )));
        }
        let (approved, reason) = match decision {
            ApprovalDecision::Granted { note } => (true, note),
            ApprovalDecision::Denied { reason } => (false, reason),
        };
        self.bus.submit_approval(&self.token.principal, GrantApprovalPayload {
            approval_id,
            correlation_id,
            payload_hash,
            expires_at,
            approved,
            reason: reason.map(ApprovalReason::into_string),
        })
    }
}

fn finish_principal(bus: &EventBus, launch: LaunchId, manifest: &ValidatedManifest, stop_fact: Option<StopFact>) {
    let principal = &manifest.principal;
    bus.paths().clear_claims_for_owner(principal);
    bus.unsubscribe_launch(principal, launch);
    if let Some(fact) = stop_fact {
        let event = Event::fact(
            fact.thing, fact.path, fact.schema, fact.value,
            principal.clone(), manifest.principal_kind.origin(),
        );
        if let Err(err) = bus.emit(event) {
            tracing::debug!(%principal, error = %err, "could not publish final adapter lifecycle Fact");
        }
    }
    // M9: Revoke synchronously, including delegated grants, before name reuse.
    let _ = bus.grants().revoke_all_for_principal(principal, &PrincipalId::root());
    if manifest.is_policy_adapter {
        bus.grants().unregister_policy_principal(principal);
    }
    bus.grants().unregister_principal(principal);
}


/// Runs revocation effects under `entries` and defers watch-channel actions until after release,
/// avoiding lock inversion with callers holding `shutdown.borrow()` while entering `entries.read()`.
fn apply_launch_effects(bus: &EventBus, effects: Vec<LaunchEffect>, deferred: &mut Vec<ShutdownEffect>) -> bool {
    let mut finished = false;
    for effect in effects {
        match effect {
            LaunchEffect::SignalShutdown(tx) => deferred.push(ShutdownEffect::Signal(tx)),
            LaunchEffect::CloseShutdown(tx) => deferred.push(ShutdownEffect::Close(tx)),
            LaunchEffect::FinishPrincipal { launch, manifest, stop_fact } => {
                finish_principal(bus, launch, &manifest, stop_fact);
                finished = true;
            }
            LaunchEffect::RemoveEntry => {}
        }
    }
    finished
}

fn run_deferred_shutdowns(deferred: Vec<ShutdownEffect>) {
    for effect in deferred {
        match effect {
            ShutdownEffect::Signal(tx) => { let _ = tx.send(true); }
            ShutdownEffect::Close(tx) => drop(tx),
        }
    }
}

static NEXT_LAUNCH_ID: AtomicU64 = AtomicU64::new(1);

/// Core supervisor starting, monitoring, and stopping adapters.
pub struct Supervisor {
    bus: Arc<EventBus>,
    // LOCK-JUSTIFICATION: synchronous `AdapterContext` and `Supervisor` API boundary requires atomic launch-liveness checks and grant revocation without `.await`.
    entries: RwLock<HashMap<PrincipalId, SupervisedEntry>>,
}

impl Supervisor {
    /// Creates a new `Supervisor` bound to `bus`.
    pub fn new(bus: Arc<EventBus>) -> Arc<Self> {
        Arc::new(Self { bus, entries: RwLock::new(HashMap::new()) })
    }

    pub fn bus(&self) -> &Arc<EventBus> {
        &self.bus
    }

    /// Starts a top-level adapter approved by `PrincipalId::root()`.
    pub fn start_root_adapter(
        self: &Arc<Self>,
        adapter: Arc<dyn Adapter>,
    ) -> Result<AdapterHandle, CoreError> {
        let manifest = Arc::new(adapter.manifest().clone().validate_into()?);

        if manifest.principal.is_root() {
            return Err(CoreError::Denied(
                "adapter cannot register as the root principal".to_string(),
            ));
        }

        let effective_sandbox = manifest.sandbox.clone();
        let principal = manifest.principal.clone();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let launch = LaunchId::new(NEXT_LAUNCH_ID.fetch_add(1, Ordering::SeqCst));

        // Reserve entry and install grants atomically under the entries write guard so a
        // stale stopped task can never race with a freshly restarted generation (M9).
        {
            let mut guard = self.entries.write();
            if guard.get(&principal).is_some_and(SupervisedEntry::is_live) {
                return Err(CoreError::Adapter(format!(
                    "adapter '{principal}' is already registered"
                )));
            }
            guard.insert(
                principal.clone(),
                SupervisedEntry::new_running(
                    launch, manifest.clone(), effective_sandbox.clone(), shutdown_tx,
                ),
            );

            self.bus.grants().clear_parent_link(&principal);
            self.bus.grants().register_principal(principal.clone(), manifest.principal_kind, manifest.subscriber_class);
            if manifest.is_policy_adapter {
                self.bus.grants().register_policy_principal(principal.clone());
            }

            let mut added_ok = Ok(());
            for mut grant in manifest.bus_grants.clone() {
                grant.principal = principal.clone();
                grant.issued_by = PrincipalId::root();
                if let Err(err) = self.bus.grants().add_grant(grant) {
                    added_ok = Err(err);
                    break;
                }
            }
            if let Err(err) = added_ok {
                guard.remove(&principal);
                let _ = self.bus.grants().revoke_all_for_principal(&principal, &PrincipalId::root());
                if manifest.is_policy_adapter {
                    self.bus.grants().unregister_policy_principal(&principal);
                }
                self.bus.grants().unregister_principal(&principal);
                return Err(err);
            }
        }

        self.spawn_task(adapter, manifest, effective_sandbox, shutdown_rx, launch)
    }

    /// Spawns a child adapter on behalf of `parent_principal`.
    ///
    /// Enforces:
    /// - C2: Supervisor derives child principal STRICTLY as `<parent_path>/<child_name>`
    ///   (never child-chosen!), rejects principals that already exist or hold grants,
    ///   and installs delegated grants ONLY after launch reservation succeeds.
    /// - H1: Monotonic delegation (`effective(child) = effective(parent) ∩ child_manifest`),
    ///   inherited `SubscriberClass` and `PrincipalKind`, parent->child links for cascading revocation.
    pub fn spawn_child_adapter(
        self: &Arc<Self>,
        parent_principal: &PrincipalId,
        child: Arc<dyn Adapter>,
    ) -> Result<AdapterHandle, CoreError> {
        self.spawn_child_adapter_for_launch(parent_principal, None, child)
    }

    fn spawn_child_adapter_for_launch(
        self: &Arc<Self>,
        parent_principal: &PrincipalId,
        expected_parent_launch: Option<LaunchId>,
        child: Arc<dyn Adapter>,
    ) -> Result<AdapterHandle, CoreError> {
        let mut child_manifest = child.manifest().clone().validate_into()?;

        if child_manifest.is_policy_adapter {
            return Err(CoreError::PolicySelfElevation(
                "child adapters cannot self-register as a policy adapter".to_string(),
            ));
        }

        // Look up running parent metadata and bind to its exact launch generation.
        let (parent_launch, parent_sandbox, parent_owned_prefix, parent_sub_class, parent_kind) = {
            let guard = self.entries.read();
            let Some(parent_entry) = guard.get(parent_principal) else {
                return Err(CoreError::Denied(format!(
                    "parent adapter '{parent_principal}' is not running"
                )));
            };
            let live = match expected_parent_launch {
                Some(launch) => parent_entry.is_live_launch(launch),
                None => parent_entry.is_live(),
            };
            if !live {
                return Err(CoreError::Denied(format!(
                    "parent adapter '{parent_principal}' is not running"
                )));
            }
            (
                parent_entry.launch(),
                parent_entry.effective_sandbox().to_vec(),
                parent_entry.manifest().owned_prefix.clone(),
                parent_entry.manifest().subscriber_class,
                parent_entry.manifest().principal_kind,
            )
        };

        // C2: Derive child principal strictly as `<parent_path>/<child_name>` (never child-chosen!).
        let derived_path = Path::new(format!(
            "{}/{}",
            parent_principal.as_str().trim_end_matches('/'),
            child_manifest.name.trim()
        ))?;
        let derived_principal = PrincipalId(derived_path);

        if derived_principal.is_root() {
            return Err(CoreError::Denied(
                "child principal cannot be root".to_string(),
            ));
        }

        // Enforce child owned_prefix stays within parent's owned_prefix.
        if !child_manifest.owned_prefix.is_under(&parent_owned_prefix) {
            return Err(CoreError::Denied(format!(
                "child owned_prefix '{}' is outside parent owned_prefix '{parent_owned_prefix}'",
                child_manifest.owned_prefix
            )));
        }

        // C2: Reject principals that are currently running or already hold grants/registration!
        // Stopped adapters have their grants revoked and registration cleared so names can be reused.
        let active_entry = self
            .entries
            .read()
            .get(&derived_principal)
            .is_some_and(SupervisedEntry::is_live);
        if active_entry
            || self.bus.grants().has_any_grants(&derived_principal)
            || self.bus.grants().is_principal_registered(&derived_principal)
        {
            return Err(CoreError::Denied(format!(
                "derived child principal '{derived_principal}' already exists or holds grants"
            )));
        }

        // Verify parent holds BusAction::Spawn for child's owned_prefix.
        let spawn_schema = SchemaName::adapter_health();
        let spawn_thing = self
            .bus
            .paths()
            .resolve(&child_manifest.owned_prefix)
            .unwrap_or_else(|| self.bus.system_thing_id());
        let spawn_check = GrantCheck {
            principal: parent_principal,
            subscriber_class: parent_sub_class,
            action: BusAction::Spawn,
            thing_id: spawn_thing,
            path: &child_manifest.owned_prefix,
            schema: &spawn_schema,
            schema_ephemeral: false,
            schema_safety: SafetyClass::Standard,
            thing_mounted_at: self
                .bus
                .paths()
                .mounted_at(spawn_thing, &child_manifest.owned_prefix),
            provenance: Provenance::from_origin(parent_kind.origin()),
            hop_count: 1,
            now: Utc::now(),
        };
        if !matches!(
            self.bus.grants().evaluate(&spawn_check),
            GrantDecision::Allow { .. }
        ) {
            return Err(CoreError::Denied(format!(
                "parent '{parent_principal}' lacks Spawn grant for '{}'",
                child_manifest.owned_prefix
            )));
        }

        // H1: Inherit PrincipalKind and SubscriberClass monotonically from parent.
        let effective_kind = match parent_kind {
            PrincipalKind::LlmAgent => PrincipalKind::LlmAgent,
            PrincipalKind::ExternalUntrusted => PrincipalKind::ExternalUntrusted,
            _ => child_manifest.principal_kind,
        };
        let mut effective_sub_class = match parent_sub_class {
            SubscriberClass::Agent => SubscriberClass::Agent,
            SubscriberClass::Storage => SubscriberClass::Storage,
            SubscriberClass::Standard => child_manifest.subscriber_class,
        };
        if effective_kind == PrincipalKind::LlmAgent {
            effective_sub_class = SubscriberClass::Agent;
        }

        // Only the supervisor can narrow a validated declaration. Both kinds
        // come from validated manifests, so neither can be Human.
        child_manifest.0.principal = derived_principal.clone();
        child_manifest.0.principal_kind = effective_kind;
        child_manifest.0.subscriber_class = effective_sub_class;
        let child_manifest = Arc::new(child_manifest);

        let effective = self.bus.grants().delegate_for_child(
            parent_principal,
            &derived_principal,
            &child_manifest.bus_grants,
            &child_manifest.sandbox,
            &parent_sandbox,
            self.bus.paths(),
        )?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let launch = LaunchId::new(NEXT_LAUNCH_ID.fetch_add(1, Ordering::SeqCst));

        // C2 & M9: Re-verify parent launch, reserve entry, register principal, and install
        // delegated grants atomically under the entries write guard.
        {
            let mut guard = self.entries.write();
            if !guard.get(parent_principal).is_some_and(|e| e.is_live_launch(parent_launch)) {
                return Err(CoreError::Denied(format!(
                    "parent adapter '{parent_principal}' is not running"
                )));
            }
            let active_entry = guard.get(&derived_principal).is_some_and(SupervisedEntry::is_live);
            if active_entry
                || self.bus.grants().has_any_grants(&derived_principal)
                || self.bus.grants().is_principal_registered(&derived_principal)
            {
                return Err(CoreError::Denied(format!(
                    "derived child principal '{derived_principal}' already exists or holds grants"
                )));
            }
            guard.insert(
                derived_principal.clone(),
                SupervisedEntry::new_running(
                    launch, child_manifest.clone(), effective.sandbox.clone(), shutdown_tx,
                ),
            );

            self.bus.grants().register_principal(derived_principal.clone(), effective_kind, effective_sub_class);
            if let Err(err) = self.bus.grants().install_delegated_grants(
                parent_principal,
                &derived_principal,
                &effective,
            ) {
                guard.remove(&derived_principal);
                let _ = self.bus.grants().revoke_all_for_principal(&derived_principal, &PrincipalId::root());
                self.bus.grants().unregister_principal(&derived_principal);
                return Err(err);
            }
        }

        self.spawn_task(child, child_manifest, effective.sandbox, shutdown_rx, launch)
    }

    fn spawn_task(
        self: &Arc<Self>,
        adapter: Arc<dyn Adapter>,
        manifest: Arc<ValidatedManifest>,
        effective_sandbox: Vec<SandboxCapability>,
        shutdown_rx: watch::Receiver<bool>,
        launch: LaunchId,
    ) -> Result<AdapterHandle, CoreError> {
        let principal = manifest.principal.clone();
        let effective_subscriber_class = manifest.subscriber_class;
        let effective_principal_kind = manifest.principal_kind;

        let ctx = AdapterContext {
            manifest,
            bus: Arc::clone(&self.bus),
            supervisor: Arc::downgrade(self),
            launch,
            shutdown: shutdown_rx.clone(),
            mount_hook: None,
        };
        let sup_weak = Arc::downgrade(self);
        let task_principal = principal.clone();
        let (exited_tx, exited) = watch::channel(None);

        tokio::spawn(async move {
            // The adapter runs in a task of its own, so a panic in its code ends that task
            // and comes back here as a value: it is recorded as a failure like any other,
            // instead of ending this task too and leaving the adapter marked running.
            let result = match tokio::spawn(async move { adapter.run(ctx, shutdown_rx).await }).await
            {
                Ok(result) => result,
                Err(joined) if joined.is_panic() => {
                    Err(panic_failure(&panic_message(joined.into_panic().as_ref())))
                }
                Err(_) => Err(CoreError::Adapter("It was stopped before it finished".to_string())),
            };
            let signal = if let Some(sup) = sup_weak.upgrade() {
                let outcome = match result {
                    Ok(()) => LaunchOutcome::Stopped,
                    Err(err) => LaunchOutcome::Failed { message: err.to_string() },
                };
                // M9: `step` rejects stale `LaunchId`s so an old task can never revoke a
                // restarted adapter's grants or clobber its status.
                sup.step_and_apply(&task_principal, LaunchEvent::TaskExited { launch, outcome });
                ExitSignal::Processed
            } else {
                ExitSignal::SupervisorDropped
            };
            let _ = exited_tx.send(Some(signal));
        });

        Ok(AdapterHandle {
            principal, effective_sandbox, effective_subscriber_class, effective_principal_kind, exited,
        })
    }

    fn step_and_apply(&self, principal: &PrincipalId, event: LaunchEvent) -> bool {
        let mut deferred = Vec::new();
        let finished = {
            let mut guard = self.entries.write();
            match step_entry(&mut guard, principal, event) {
                Some(Ok(effects)) => apply_launch_effects(&self.bus, effects, &mut deferred),
                Some(Err(_)) | None => false,
            }
        };
        run_deferred_shutdowns(deferred);
        finished
    }

    /// Signals a running adapter to stop, revokes its grants & bumps its epoch (M9).
    ///
    /// Returns `true` only when a live launch was stopped; an already-finished entry is
    /// removed without revoking grants or bumping `GrantEpoch` a second time.
    /// If the removed adapter was the last active policy adapter, the core
    /// immediately transitions to fail-closed mode on `Ask` and unknowns.
    pub fn stop_adapter(&self, principal: &PrincipalId) -> bool {
        self.step_and_apply(principal, LaunchEvent::StopRequested)
    }

    /// Unmounts every Thing a stopped adapter (or any child derived from it) registered and
    /// drops their retained state, so what it exposed leaves the tree with it.
    ///
    /// Refuses while that adapter or one of its children is starting or running: Things never
    /// vanish from under a live owner. Records keep their `ThingId`s (Invariant 1), and the
    /// identities stay remembered: if the adapter is started again and mounts the same paths,
    /// its Things come back with the same ids. [`crate::PathTree::forget_owned_by`] is what
    /// makes the next mount a new Thing.
    pub fn retire_owned_things(&self, principal: &PrincipalId) -> Result<Vec<ThingId>, CoreError> {
        let entries = self.entries.read();
        let live = entries.iter().any(|(supervised, entry)| {
            entry.is_live() && crate::kernel::principal_is_or_descends_from(supervised, principal)
        });
        if live {
            return Err(CoreError::Denied(format!(
                "adapter '{principal}' is still running; stop it before retiring its Things"
            )));
        }
        let removed = self.bus.paths().unmount_owned_by(principal);
        Ok(self.bus.evict_unmounted(removed))
    }

    /// Stops all supervised adapters and cleans up their grants.
    pub fn shutdown_all(&self) {
        self.drain_all(|| LaunchEvent::StopRequested);
    }

    fn drain_all(&self, event: fn() -> LaunchEvent) {
        let mut deferred = Vec::new();
        {
            let mut guard = self.entries.write();
            for (_, entry) in guard.drain() {
                if let (_, Ok(effects)) = entry.step(event()) {
                    apply_launch_effects(&self.bus, effects, &mut deferred);
                }
            }
        }
        run_deferred_shutdowns(deferred);
    }

    /// Returns the lifecycle status of an adapter.
    pub fn status(&self, principal: &PrincipalId) -> Option<AdapterStatus> {
        self.entries.read().get(principal).map(SupervisedEntry::status)
    }

    /// Returns the effective sandbox capabilities granted to a running adapter.
    pub fn effective_sandbox(&self, principal: &PrincipalId) -> Option<Vec<SandboxCapability>> {
        self.entries.read().get(principal).map(|e| e.effective_sandbox().to_vec())
    }

    /// Returns the count of currently running adapters.
    pub fn running_count(&self) -> usize {
        self.entries.read().values().filter(|e| e.is_live()).count()
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // Close senders without calling `send(true)` so dropping the last `Arc` on a thread
        // holding `shutdown.borrow()` (for example when returning from a guarded preview)
        // cannot self-deadlock.
        self.drain_all(|| LaunchEvent::SupervisorDropped);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    struct IdleAdapter {
        manifest: AdapterManifest,
        ready_tx: tokio::sync::mpsc::UnboundedSender<(AdapterContext, watch::Receiver<bool>)>,
    }

    #[async_trait]
    impl Adapter for IdleAdapter {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }

        async fn run(
            &self,
            ctx: AdapterContext,
            mut shutdown: watch::Receiver<bool>,
        ) -> Result<(), CoreError> {
            let _ = self.ready_tx.send((ctx, shutdown.clone()));
            wait_for_shutdown(&mut shutdown).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn with_live_launch_dropping_last_supervisor_under_held_borrow_does_not_deadlock() {
        let bus = EventBus::new("with-live-launch-drop");
        let supervisor = Supervisor::new(Arc::clone(&bus));
        let principal = PrincipalId::new("/adapters/drop-in-guard").unwrap();
        let manifest = AdapterManifest {
            name: "drop-in-guard".into(),
            version: "1".into(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/drop-in-guard").unwrap(),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![],
            sandbox: vec![],
        };
        let (ready_tx, mut ready_rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = supervisor
            .start_root_adapter(Arc::new(IdleAdapter { manifest, ready_tx }))
            .unwrap();
        let (ctx, shutdown_rx) = tokio::time::timeout(Duration::from_secs(2), ready_rx.recv())
            .await
            .expect("adapter did not start")
            .expect("ready channel closed");

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let bus_for_thread = Arc::clone(&bus);
        let p_for_thread = principal.clone();
        let worker = std::thread::spawn(move || {
            let borrow = shutdown_rx.borrow();
            assert!(!*borrow);
            assert_eq!(Arc::strong_count(&supervisor), 1);
            // Drop the host's last Arc inside `with_live_launch` so returning from it drops the
            // upgraded final `Arc<Supervisor>` on this thread while `borrow` is still held.
            let res = ctx.with_live_launch(move || {
                assert_eq!(Arc::strong_count(&supervisor), 2);
                drop(supervisor);
                Ok(())
            });
            assert!(res.is_ok(), "{res:?}");
            assert!(!bus_for_thread.grants().is_principal_registered(&p_for_thread));
            assert!(!*borrow);
            assert!(shutdown_rx.has_changed().is_err());
            drop(borrow);
            let _ = done_tx.send(());
        });

        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("dropping final upgraded Supervisor under shutdown.borrow() deadlocked");
        worker.join().expect("worker thread panicked");

        let exit = tokio::time::timeout(Duration::from_secs(2), handle.wait_for_exit())
            .await
            .expect("adapter did not exit after supervisor drop");
        assert_eq!(exit, Err(ExitWaitError::SupervisorDropped));
    }
}
