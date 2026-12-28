//! Retiring what a stopped owner exposed, and an owner unmounting its own mounts.
//!
//! - `KernelPathState::unmount_owned_by` (pure): every mount of every Thing owned by a
//!   principal or its children goes, nothing else does, and identities are never reused.
//! - `KernelInput::UnmountOwnedBy` drops the retained state of those Things.
//! - `Supervisor::retire_owned_things` refuses while the owner runs, then unmounts and evicts.
//! - `AdapterContext::unmount_owned` only touches the adapter's own mounts.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use tokio::sync::{mpsc, watch};
use wrath_core::kernel::{
    principal_is_or_descends_from, step, KernelInput, KernelPathState, KernelState,
};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, CoreError, Event, EventBus,
    Grant, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Schema,
    SchemaName, SchemaPattern, SubscriberClass, Supervisor, ThingId,
};
use uuid::Uuid;

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn principal(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().unwrap()
}

fn id(n: u128) -> ThingId {
    ThingId {
        id: Uuid::from_u128(n),
        generation: 0,
    }
}

#[test]
fn descent_is_by_whole_segments_only() {
    let parent = principal("/adapters/wled");
    assert!(principal_is_or_descends_from(&parent, &parent));
    assert!(principal_is_or_descends_from(
        &principal("/adapters/wled/porch"),
        &parent
    ));
    assert!(principal_is_or_descends_from(
        &principal("/adapters/wled/porch/strip"),
        &parent
    ));
    assert!(!principal_is_or_descends_from(
        &principal("/adapters/wled2"),
        &parent
    ));
    assert!(!principal_is_or_descends_from(
        &principal("/adapters"),
        &parent
    ));
}

#[test]
fn unmount_owned_by_takes_every_mount_of_the_owner_and_its_children_only() {
    let mut state = KernelPathState::new();
    let owner = principal("/adapters/wled");
    let child = principal("/adapters/wled/porch");
    let sibling = principal("/adapters/wled2");
    state
        .register(
            p("/wled/kitchen"),
            vec![],
            vec![],
            Some(owner.clone()),
            id(1),
            t0(),
        )
        .unwrap();
    state
        .mount_alias(id(1), p("/home/kitchen/strip"), t0())
        .unwrap();
    state
        .register(p("/wled/porch"), vec![], vec![], Some(child), id(2), t0())
        .unwrap();
    state
        .register(p("/wled2/hall"), vec![], vec![], Some(sibling), id(3), t0())
        .unwrap();
    state
        .register(p("/home/note"), vec![], vec![], None, id(4), t0())
        .unwrap();

    let gone = state.unmount_owned_by(&owner);
    assert_eq!(
        gone,
        vec![
            (id(1), vec![p("/home/kitchen/strip"), p("/wled/kitchen")]),
            (id(2), vec![p("/wled/porch")]),
        ]
    );
    for path in ["/wled/kitchen", "/home/kitchen/strip", "/wled/porch"] {
        assert_eq!(state.resolve(&p(path)), None, "{path} must be unmounted");
    }
    assert_eq!(state.resolve(&p("/wled2/hall")), Some(id(3)));
    assert_eq!(state.resolve(&p("/home/note")), Some(id(4)));

    // Identity is not the path: the records stay, and nothing is returned a second time.
    assert!(state.get(id(1)).is_some());
    assert!(!state.has_mounts(id(1)));
    assert!(state.unmount_owned_by(&owner).is_empty());

    // The same path can be mounted again, but only with a fresh identity.
    assert!(state
        .register(
            p("/wled/kitchen"),
            vec![],
            vec![],
            Some(owner.clone()),
            id(1),
            t0()
        )
        .is_err());
    state
        .register(p("/wled/kitchen"), vec![], vec![], Some(owner), id(5), t0())
        .unwrap();
    assert_eq!(state.resolve(&p("/wled/kitchen")), Some(id(5)));
}

#[test]
fn unmount_owned_path_refuses_someone_elses_mount() {
    let mut state = KernelPathState::new();
    let owner = principal("/adapters/a");
    state
        .register(
            p("/a/one"),
            vec![],
            vec![],
            Some(owner.clone()),
            id(1),
            t0(),
        )
        .unwrap();
    state.mount_alias(id(1), p("/a/alias"), t0()).unwrap();
    state
        .register(
            p("/a/foreign"),
            vec![],
            vec![],
            Some(principal("/adapters/b")),
            id(2),
            t0(),
        )
        .unwrap();
    state
        .register(p("/a/unowned"), vec![], vec![], None, id(3), t0())
        .unwrap();

    assert!(matches!(
        state.unmount_owned_path(&p("/a/foreign"), &owner),
        Err(CoreError::Denied(_))
    ));
    assert!(matches!(
        state.unmount_owned_path(&p("/a/unowned"), &owner),
        Err(CoreError::Denied(_))
    ));
    assert!(matches!(
        state.unmount_owned_path(&p("/a/missing"), &owner),
        Err(CoreError::PathNotFound(_))
    ));
    assert_eq!(
        state.unmount_owned_path(&p("/a/alias"), &owner).unwrap(),
        (id(1), false)
    );
    assert_eq!(
        state.unmount_owned_path(&p("/a/one"), &owner).unwrap(),
        (id(1), true)
    );
    assert_eq!(state.resolve(&p("/a/foreign")), Some(id(2)));
}

#[test]
fn the_pure_step_unmounts_every_thing_of_a_retired_owner() {
    let mut state = KernelState::new("retire-bus", 7, t0());
    let owner = principal("/adapters/sensor-feed");
    step(
        &mut state,
        KernelInput::MountThing {
            path: p("/feed/one"),
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            owner: Some(owner.clone()),
        },
        t0(),
    )
    .unwrap();
    step(&mut state, KernelInput::UnmountOwnedBy { owner }, t0()).unwrap();
    assert_eq!(state.paths().resolve(&p("/feed/one")), None);
}

/// Registers one Thing under its prefix, emits a retained reading, then serves unmount
/// requests sent over a channel and reports each result back.
struct Exposer {
    manifest: AdapterManifest,
    thing_path: Path,
    schema: SchemaName,
    requests: tokio::sync::Mutex<Option<mpsc::Receiver<Path>>>,
    results: mpsc::Sender<Result<ThingId, String>>,
    mounted: mpsc::Sender<ThingId>,
}

#[async_trait]
impl Adapter for Exposer {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let thing =
            ctx.register_thing(self.thing_path.clone(), vec![self.schema.clone()], vec![])?;
        ctx.emit(Event::fact(
            thing,
            self.thing_path.clone(),
            self.schema.clone(),
            json!({"value": 1}),
            ctx.principal().clone(),
            Origin::Adapter,
        ))?;
        let _ = self.mounted.send(thing).await;
        let mut requests = self.requests.lock().await.take();
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                Some(path) = async {
                    match requests.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let _ = self.results.send(ctx.unmount_owned(&path).map_err(|e| e.to_string())).await;
                }
            }
        }
    }
}

struct Started {
    bus: Arc<EventBus>,
    supervisor: Arc<Supervisor>,
    owner: PrincipalId,
    thing: ThingId,
    schema: SchemaName,
    unmount: mpsc::Sender<Path>,
    results: mpsc::Receiver<Result<ThingId, String>>,
}

async fn start_exposer(bus_id: &str) -> Started {
    let bus = EventBus::new(bus_id);
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let schema = SchemaName::parse("reading@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({})).with_retained(true))
        .unwrap();
    let owner = principal("/adapters/exposer");
    let (unmount, requests) = mpsc::channel(4);
    let (results_tx, results) = mpsc::channel(4);
    let (mounted_tx, mut mounted) = mpsc::channel(1);
    let adapter = Arc::new(Exposer {
        manifest: AdapterManifest {
            name: "exposer".to_string(),
            version: "0.1.0".to_string(),
            principal: owner.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/exposer"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema.clone()],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                owner.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(PathGlob::new("/exposer/**").unwrap()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )],
            sandbox: vec![],
        },
        thing_path: p("/exposer/one"),
        schema: schema.clone(),
        requests: tokio::sync::Mutex::new(Some(requests)),
        results: results_tx,
        mounted: mounted_tx,
    });
    supervisor.start_root_adapter(adapter).unwrap();
    let thing = tokio::time::timeout(Duration::from_secs(5), mounted.recv())
        .await
        .expect("the adapter mounts its Thing")
        .expect("mounted");
    assert!(
        bus.retained_event(thing, &schema).is_some(),
        "the reading is retained"
    );
    Started {
        bus,
        supervisor,
        owner,
        thing,
        schema,
        unmount,
        results,
    }
}

#[tokio::test]
async fn retiring_a_stopped_owner_unmounts_its_things_and_drops_their_state() {
    let started = start_exposer("retire-live").await;
    let refused = started.supervisor.retire_owned_things(&started.owner);
    assert!(
        matches!(refused, Err(CoreError::Denied(_))),
        "never while it runs"
    );
    assert!(started.bus.paths().resolve(&p("/exposer/one")).is_some());

    assert!(started.supervisor.stop_adapter(&started.owner));
    assert!(!matches!(
        started.supervisor.status(&started.owner),
        Some(AdapterStatus::Running)
    ));
    let retired = started
        .supervisor
        .retire_owned_things(&started.owner)
        .unwrap();
    assert_eq!(retired, vec![started.thing]);
    assert_eq!(started.bus.paths().resolve(&p("/exposer/one")), None);
    assert!(started
        .bus
        .retained_event(started.thing, &started.schema)
        .is_none());
    assert!(started
        .supervisor
        .retire_owned_things(&started.owner)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn an_adapter_unmounts_only_its_own_mounts() {
    let mut started = start_exposer("unmount-own").await;
    started
        .bus
        .paths()
        .register(p("/exposer/planted"), vec![], vec![])
        .unwrap();
    started
        .bus
        .paths()
        .register(p("/elsewhere/x"), vec![], vec![])
        .unwrap();

    for (path, ok) in [
        ("/elsewhere/x", false),
        ("/exposer/planted", false),
        ("/exposer/one", true),
    ] {
        started.unmount.send(p(path)).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), started.results.recv())
            .await
            .expect("answered")
            .expect("open");
        assert_eq!(result.is_ok(), ok, "{path}: {result:?}");
    }
    assert!(started.bus.paths().resolve(&p("/elsewhere/x")).is_some());
    assert!(started
        .bus
        .paths()
        .resolve(&p("/exposer/planted"))
        .is_some());
    assert_eq!(started.bus.paths().resolve(&p("/exposer/one")), None);
    assert!(started
        .bus
        .retained_event(started.thing, &started.schema)
        .is_none());
    started.supervisor.stop_adapter(&started.owner);
}

struct PauseGate {
    armed: std::sync::atomic::AtomicBool,
    entered: std::sync::mpsc::SyncSender<()>,
    // LOCK-JUSTIFICATION: synchronous journal trait boundary in tests.
    release: parking_lot::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl PauseGate {
    fn new() -> (
        Self,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::SyncSender<()>,
    ) {
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        (
            Self {
                armed: std::sync::atomic::AtomicBool::new(true),
                entered: entered_tx,
                release: parking_lot::Mutex::new(release_rx),
            },
            entered_rx,
            release_tx,
        )
    }

    fn wait_if_armed(&self) {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.entered.send(()).expect("notify pause entered");
            self.release
                .lock()
                .recv_timeout(Duration::from_secs(5))
                .expect("release pause");
        }
    }
}

struct PausingJournals {
    // LOCK-JUSTIFICATION: synchronous `IdentityJournal::record` trait boundary in tests.
    identities: parking_lot::Mutex<std::collections::BTreeMap<Path, wrath_core::KnownThing>>,
    // LOCK-JUSTIFICATION: synchronous `MountJournal` trait boundary in tests.
    mounts: parking_lot::Mutex<std::collections::BTreeSet<Path>>,
    mount_delete_gate: PauseGate,
    identity_delete_gate: PauseGate,
}

impl wrath_core::MountJournal for PausingJournals {
    fn record_mount(&self, record: &wrath_core::ThingRecord) -> Result<(), CoreError> {
        self.mounts.lock().insert(record.primary_path.clone());
        Ok(())
    }

    fn remove_mount(&self, path: &Path) -> Result<(), CoreError> {
        self.mount_delete_gate.wait_if_armed();
        self.mounts.lock().remove(path);
        Ok(())
    }

    fn promote_mount(
        &self,
        evicted: &Path,
        promoted: &wrath_core::ThingRecord,
    ) -> Result<(), CoreError> {
        self.mount_delete_gate.wait_if_armed();
        let mut mounts = self.mounts.lock();
        mounts.remove(evicted);
        mounts.insert(promoted.primary_path.clone());
        Ok(())
    }
}

impl wrath_core::IdentityJournal for PausingJournals {
    fn record(
        &self,
        path: &Path,
        known: Option<&wrath_core::KnownThing>,
    ) -> Result<(), CoreError> {
        if known.is_none() {
            self.identity_delete_gate.wait_if_armed();
        }
        let mut entries = self.identities.lock();
        match known {
            Some(known) => {
                entries.insert(path.clone(), known.clone());
            }
            None => {
                entries.remove(path);
            }
        }
        Ok(())
    }
}

/// Mounts two Things and calls `ctx.evict_owned` for each requested path until the request
/// channel closes, allowing a post-stop call on the stopped launch's `AdapterContext`.
struct Evictor {
    manifest: AdapterManifest,
    schema: SchemaName,
    mounted: mpsc::Sender<(ThingId, ThingId, watch::Receiver<bool>)>,
    // LOCK-JUSTIFICATION: `Adapter::run` takes `&self` so the test receiver is moved out once.
    requests: tokio::sync::Mutex<Option<mpsc::Receiver<Path>>>,
    results: mpsc::Sender<Result<(), CoreError>>,
}

#[async_trait]
impl Adapter for Evictor {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let one_path = p("/evictor/one");
        let two_path = p("/evictor/two");
        let one = ctx.register_thing(one_path.clone(), vec![self.schema.clone()], vec![])?;
        let two = ctx.register_thing(two_path.clone(), vec![self.schema.clone()], vec![])?;
        for (thing, path) in [(one, one_path), (two, two_path)] {
            ctx.emit(Event::fact(
                thing,
                path,
                self.schema.clone(),
                json!({"value": 1}),
                ctx.principal().clone(),
                Origin::Adapter,
            ))?;
        }
        let _ = self.mounted.send((one, two, shutdown)).await;
        if let Some(mut rx) = self.requests.lock().await.take() {
            while let Some(path) = rx.recv().await {
                let _ = self.results.send(ctx.evict_owned(&path)).await;
            }
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evict_owned_cannot_be_split_by_stop_adapter() {
    use std::sync::mpsc::{sync_channel, RecvTimeoutError};
    use wrath_core::{IdentityJournal, MountJournal, PathTree};

    let bus = EventBus::new("evict-stop-race");
    let (mount_delete_gate, entered_mount_rx, release_mount_tx) = PauseGate::new();
    let (identity_delete_gate, entered_id_rx, release_id_tx) = PauseGate::new();
    let journal = Arc::new(PausingJournals {
        identities: parking_lot::Mutex::new(std::collections::BTreeMap::new()),
        mounts: parking_lot::Mutex::new(std::collections::BTreeSet::new()),
        mount_delete_gate,
        identity_delete_gate,
    });
    bus.paths()
        .set_identity_journal(Arc::clone(&journal) as Arc<dyn IdentityJournal>);
    bus.paths()
        .set_mount_journal(Arc::clone(&journal) as Arc<dyn MountJournal>);

    let supervisor = Supervisor::new(Arc::clone(&bus));
    let schema = SchemaName::parse("reading@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({})).with_retained(true))
        .unwrap();
    let owner = principal("/adapters/evictor");
    let (mounted_tx, mut mounted_rx) = mpsc::channel(1);
    let (req_tx, req_rx) = mpsc::channel(4);
    let (res_tx, mut res_rx) = mpsc::channel(4);
    let adapter = Arc::new(Evictor {
        manifest: AdapterManifest {
            name: "evictor".to_string(),
            version: "0.1.0".to_string(),
            principal: owner.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/evictor"),
            is_policy_adapter: false,
            schemas_emitted: vec![schema.clone()],
            schemas_accepted: vec![],
            bus_grants: vec![Grant::new(
                owner.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(PathGlob::new("/evictor/**").unwrap()),
                SchemaPattern::Exact(schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            )],
            sandbox: vec![],
        },
        schema: schema.clone(),
        mounted: mounted_tx,
        requests: tokio::sync::Mutex::new(Some(req_rx)),
        results: res_tx,
    });
    supervisor.start_root_adapter(adapter).unwrap();

    let (id_one, id_two, shutdown_rx) =
        tokio::time::timeout(Duration::from_secs(5), mounted_rx.recv())
            .await
            .expect("mounted in time")
            .expect("mounted");
    let one = p("/evictor/one");
    let two = p("/evictor/two");
    assert!(bus.retained_event(id_one, &schema).is_some());
    assert!(bus.retained_event(id_two, &schema).is_some());

    // Pause in `MountJournal::remove_mount` (the unmount phase, before identity deletion begins).
    // A separately guarded unmount+forget would hold only its first launch guard here and drop it
    // before acquiring a second guard for `forget_owned_path`.
    req_tx.send(one.clone()).await.unwrap();
    entered_mount_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("evict_owned entered mount removal");
    assert!(journal.identities.lock().contains_key(&one));

    // Queue `stop_adapter` as a pending writer on the supervisor's `entries` RwLock. Because
    // `parking_lot::RwLock` sets its writer bit before waiting for active readers to drain, any
    // subsequent `entries.read()` (such as a second `change_mount` guard) is blocked until
    // `stop_adapter` finishes.
    let (stop_started_tx, stop_started_rx) = sync_channel(1);
    let (stop_done_tx, stop_done_rx) = sync_channel(1);
    let sup_for_stop = Arc::clone(&supervisor);
    let owner_for_stop = owner.clone();
    let stopper = std::thread::spawn(move || {
        let _ = stop_started_tx.send(());
        let stopped = sup_for_stop.stop_adapter(&owner_for_stop);
        let _ = stop_done_tx.send(stopped);
    });
    stop_started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    // Probe `Supervisor::status` (which only reads `entries`, never `PathTree::state`) until it
    // blocks behind `stop_adapter`'s pending write lock.
    let (probe_req_tx, probe_req_rx) = sync_channel::<()>(1);
    let (probe_ack_tx, probe_ack_rx) = sync_channel::<()>(1);
    let sup_for_probe = Arc::clone(&supervisor);
    let owner_for_probe = owner.clone();
    let probe = std::thread::spawn(move || {
        while probe_req_rx.recv().is_ok() {
            let _ = sup_for_probe.status(&owner_for_probe);
            if probe_ack_tx.send(()).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut writer_queued = false;
    while std::time::Instant::now() < deadline {
        probe_req_tx.send(()).unwrap();
        match probe_ack_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(()) => std::thread::yield_now(),
            Err(RecvTimeoutError::Timeout) => {
                writer_queued = true;
                break;
            }
            Err(RecvTimeoutError::Disconnected) => panic!("status probe exited early"),
        }
    }
    assert!(
        writer_queued,
        "stop_adapter must queue on the supervisor launch guard while evict_owned removes the mount"
    );
    // `stop_adapter` fires `shutdown_tx` right after acquiring `entries.write()` and before
    // `clear_claims_for_owner` touches `PathTree::state`, so `!*shutdown_rx.borrow()` proves it is
    // blocked on the launch guard rather than on path-state claim cleanup.
    assert!(
        !*shutdown_rx.borrow(),
        "stop_adapter must block on the launch guard before firing shutdown"
    );
    assert!(stop_done_rx.try_recv().is_err());

    // Release mount removal and cross the unmount -> forget boundary into identity deletion.
    // A separately guarded forget would lose the race to the queued `stop_adapter` writer and be
    // denied without ever entering `IdentityJournal::record(None)`; an unguarded forget would let
    // `stop_adapter` acquire `entries.write()` and fire `shutdown_tx` before we release it.
    release_mount_tx.send(()).unwrap();
    entered_id_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("evict_owned must proceed into identity deletion under the same launch guard");
    assert!(
        matches!(
            stop_done_rx.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Timeout)
        ),
        "stop_adapter must still wait across the unmount-to-forget boundary"
    );
    assert!(
        !*shutdown_rx.borrow(),
        "stop_adapter must still be blocked on the launch guard during identity deletion"
    );

    release_id_tx.send(()).unwrap();
    assert!(stop_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("stop_adapter completed"));
    assert!(*shutdown_rx.borrow());
    stopper.join().unwrap();
    drop(probe_req_tx);
    probe.join().unwrap();

    // As soon as `stop_adapter` returns, unmount, forget, durable deletion, and retained-state
    // eviction for `/evictor/one` have all completed together.
    assert_eq!(bus.paths().resolve(&one), None);
    assert_eq!(bus.paths().known(&one), None);
    assert!(bus.retained_event(id_one, &schema).is_none());
    assert!(!journal.identities.lock().contains_key(&one));
    assert!(!journal.mounts.lock().contains(&one));

    let first_res = tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
        .await
        .expect("evict answered")
        .expect("open");
    assert_eq!(first_res, Ok(()));

    // A subsequent `evict_owned` from the stopped launch is rejected without unmounting or
    // forgetting `/evictor/two`.
    req_tx.send(two.clone()).await.unwrap();
    let second_res = tokio::time::timeout(Duration::from_secs(5), res_rx.recv())
        .await
        .expect("post-stop evict answered")
        .expect("open");
    assert!(matches!(second_res, Err(CoreError::Denied(_))));
    assert_eq!(bus.paths().resolve(&two), Some(id_two));
    assert_eq!(bus.paths().known(&two).map(|k| k.thing_id), Some(id_two));
    assert!(bus.retained_event(id_two, &schema).is_some());
    assert_eq!(
        journal.identities.lock().get(&two).map(|k| k.thing_id),
        Some(id_two)
    );
    assert!(journal.mounts.lock().contains(&two));
    drop(req_tx);

    // Reconstructing after restart gives `/evictor/one` a fresh identity while keeping
    // `/evictor/two`.
    let rebuilt = PathTree::new();
    for (path, known) in journal.identities.lock().iter() {
        rebuilt.remember(path.clone(), known.clone());
    }
    let fresh_one = rebuilt
        .register_owned(one, vec![], vec![], owner.clone())
        .unwrap();
    assert_ne!(fresh_one, id_one);
    let kept_two = rebuilt.register_owned(two, vec![], vec![], owner).unwrap();
    assert_eq!(kept_two, id_two);
}
