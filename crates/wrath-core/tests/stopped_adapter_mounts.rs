//! An adapter that was stopped may still be finishing its work. Whatever it tries to mount
//! then is refused: retiring its Things happens once, right after the stop, and a mount
//! after that would outlive it, listed and impossible to control.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::json;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use uuid::Uuid;
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, AdapterStatus, BusAction, CoreError, DeliveryClass,
    Event, EventBus, EventKind, ExitWaitError, Flow, Grant, GrantEffect, GrantTarget, Origin, Path,
    PathGlob,
    PrincipalId, PrincipalKind, RejectionReason, Route, RouteFilter, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Supervisor, ThingId,
};

struct LateMounter {
    manifest: AdapterManifest,
    ready: mpsc::UnboundedSender<()>,
    outcome: mpsc::UnboundedSender<Result<(), CoreError>>,
}

#[async_trait]
impl Adapter for LateMounter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(&self, ctx: AdapterContext, mut shutdown: watch::Receiver<bool>) -> Result<(), CoreError> {
        ctx.register_thing(Path::new("/late/early")?, vec![], vec![])?;
        let _ = self.ready.send(());
        let _ = shutdown.wait_for(|stop| *stop).await;
        // Still finishing: report a connection one last time, which mounts a Thing.
        let late = ctx.register_thing(Path::new("/late/connection")?, vec![], vec![]);
        let _ = self.outcome.send(late.map(|_| ()));
        Ok(())
    }
}

#[tokio::test]
async fn a_stopped_adapter_cannot_mount_after_its_things_were_retired() {
    let bus = EventBus::new("late-mount");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let principal = PrincipalId::new("/adapters/late").unwrap();
    let (ready_tx, mut ready) = mpsc::unbounded_channel();
    let (outcome_tx, mut outcome) = mpsc::unbounded_channel();
    let adapter = LateMounter {
        manifest: AdapterManifest {
            name: "late".into(),
            version: "1".into(),
            principal: principal.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: Path::new("/late").unwrap(),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![],
            sandbox: vec![],
        },
        ready: ready_tx,
        outcome: outcome_tx,
    };
    supervisor.start_root_adapter(Arc::new(adapter)).unwrap();
    ready.recv().await.expect("adapter ran");

    assert!(supervisor.stop_adapter(&principal));
    let retired = supervisor.retire_owned_things(&principal).unwrap();
    assert_eq!(retired.len(), 1);

    let late = outcome.recv().await.expect("adapter finished");
    assert!(matches!(late, Err(CoreError::Denied(_))), "{late:?}");
    assert!(bus.paths().list().iter().all(|record| !record.primary_path.as_str().starts_with("/late")));
}

fn base_manifest(
    name: &str,
    principal: &PrincipalId,
    owned_prefix: &str,
    is_policy_adapter: bool,
    bus_grants: Vec<Grant>,
) -> AdapterManifest {
    AdapterManifest {
        name: name.into(),
        version: "1".into(),
        principal: principal.clone(),
        principal_kind: PrincipalKind::Adapter,
        subscriber_class: SubscriberClass::Standard,
        owned_prefix: Path::new(owned_prefix).unwrap(),
        is_policy_adapter,
        schemas_emitted: vec![],
        schemas_accepted: vec![],
        bus_grants,
        sandbox: vec![],
    }
}

fn allow(principal: &PrincipalId, action: BusAction, glob: &str) -> Grant {
    Grant::new(
        principal.clone(),
        action,
        GrantTarget::PathGlob(PathGlob::new(glob).unwrap()),
        SchemaPattern::Any,
        GrantEffect::Allow,
        PrincipalId::root(),
    )
}

fn assert_stopped_denied<T: std::fmt::Debug>(res: Result<T, CoreError>, label: &str) {
    match res {
        Err(CoreError::Denied(msg)) if msg.contains("has stopped") => {}
        other => panic!("{label}: expected stale-launch Denied, got {other:?}"),
    }
}

struct CaptureAdapter {
    manifest: AdapterManifest,
    ctx_tx: mpsc::UnboundedSender<AdapterContext>,
    /// When set, stays alive past `shutdown` until this watch becomes `true`.
    release: Option<watch::Receiver<bool>>,
}

#[async_trait]
impl Adapter for CaptureAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let _ = self.ctx_tx.send(ctx);
        if let Some(mut release) = self.release.clone() {
            let _ = release.wait_for(|&go| go).await;
        } else {
            let _ = shutdown.wait_for(|&stop| stop).await;
        }
        Ok(())
    }
}

struct CaptureShutdownAdapter {
    manifest: AdapterManifest,
    ready_tx: mpsc::UnboundedSender<(AdapterContext, watch::Receiver<bool>)>,
}

#[async_trait]
impl Adapter for CaptureShutdownAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let _ = self.ready_tx.send((ctx, shutdown.clone()));
        let _ = shutdown.wait_for(|&stop| stop).await;
        Ok(())
    }
}

struct ImmediateExitAdapter {
    manifest: AdapterManifest,
    fail_with: Option<String>,
}

#[async_trait]
impl Adapter for ImmediateExitAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        _ctx: AdapterContext,
        _shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        match &self.fail_with {
            Some(msg) => Err(CoreError::Adapter(msg.clone())),
            None => Ok(()),
        }
    }
}

async fn wait_until_not_running(
    supervisor: &Supervisor,
    principal: &PrincipalId,
) -> Option<AdapterStatus> {
    timeout(Duration::from_secs(2), async {
        loop {
            let status = supervisor.status(principal);
            if !matches!(status, Some(AdapterStatus::Running | AdapterStatus::Starting)) {
                return status;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("adapter did not exit in time")
}

#[tokio::test]
async fn stale_generation_cannot_exercise_authority_after_restart() {
    let bus = EventBus::new("stale-gen");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let principal = PrincipalId::new("/adapters/worker").unwrap();
    let other_p = PrincipalId::new("/adapters/other").unwrap();
    let schema = SchemaName::parse("worker.state@1").unwrap();
    let extra_schema = SchemaName::parse("worker.extra@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({ "type": "object" })))
        .unwrap();

    let grants = vec![
        allow(&principal, BusAction::Emit, "/worker/**"),
        allow(&principal, BusAction::Receive, "/worker/**"),
        allow(&principal, BusAction::Request, "/worker/**"),
        allow(&principal, BusAction::Spawn, "/worker/**"),
        allow(&principal, BusAction::Mount, "/worker/**"),
        allow(&principal, BusAction::RegisterSchema, "/worker/**"),
    ];
    let manifest = base_manifest("worker", &principal, "/worker", true, grants);

    let (ctx1_tx, mut ctx1_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = watch::channel(false);
    let handle1 = supervisor
        .start_root_adapter(Arc::new(CaptureAdapter {
            manifest: manifest.clone(),
            ctx_tx: ctx1_tx,
            release: Some(release_rx),
        }))
        .unwrap();
    let ctx1 = ctx1_rx.recv().await.expect("gen1 started");

    let node_path = Path::new("/worker/node").unwrap();
    let filter = RouteFilter::new(
        GrantTarget::PathGlob(PathGlob::new("/worker/**").unwrap()),
        SchemaPattern::Exact(schema.clone()),
    );
    // Attach handler and observer subscriptions BEFORE stopping gen1 and confirm both are live.
    let pre_stop_handler = ctx1.subscribe(filter.clone(), DeliveryClass::Latest { capacity: 8 });
    let pre_stop_obs = ctx1.subscribe_observer(filter.clone(), DeliveryClass::Latest { capacity: 8 });
    let thing1 = ctx1
        .register_thing(node_path.clone(), vec![schema.clone()], vec![schema.clone()])
        .unwrap();
    ctx1.emit(Event::fact(
        thing1,
        node_path.clone(),
        schema.clone(),
        json!({ "gen": 0 }),
        principal.clone(),
        Origin::Adapter,
    ))
    .expect("gen1 emit before stop must succeed");
    assert_eq!(
        pre_stop_handler.try_recv().expect("gen1 handler live before stop").event.payload,
        json!({ "gen": 0 })
    );
    assert_eq!(
        pre_stop_obs.try_recv().expect("gen1 observer live before stop").event.payload,
        json!({ "gen": 0 })
    );

    // Stop gen1 while its task and subscriptions remain alive, then immediately start gen2.
    assert!(supervisor.stop_adapter(&principal));
    let (ctx2_tx, mut ctx2_rx) = mpsc::unbounded_channel();
    supervisor
        .start_root_adapter(Arc::new(CaptureAdapter {
            manifest,
            ctx_tx: ctx2_tx,
            release: None,
        }))
        .unwrap();
    let ctx2 = ctx2_rx.recv().await.expect("gen2 started");

    let thing = ctx2
        .register_thing(node_path.clone(), vec![schema.clone()], vec![schema.clone()])
        .unwrap();

    let fact = |gen_num: u64| {
        Event::fact(
            thing,
            node_path.clone(),
            schema.clone(),
            json!({ "gen": gen_num }),
            principal.clone(),
            Origin::Adapter,
        )
    };
    let req = || {
        Event::request(
            thing,
            node_path.clone(),
            schema.clone(),
            json!({ "op": "ping" }),
            1_000,
            principal.clone(),
            Origin::Adapter,
        )
    };

    assert_stopped_denied(
        ctx1.mount_alias(thing, Path::new("/worker/alias").unwrap()),
        "mount_alias",
    );
    assert_stopped_denied(
        ctx1.rename_path(&node_path, Path::new("/worker/moved").unwrap()),
        "rename_path",
    );
    assert_stopped_denied(
        ctx1.register_schema(Schema::new(extra_schema, json!({ "type": "object" }))),
        "register_schema",
    );
    assert_stopped_denied(ctx1.emit(fact(1)), "emit");
    assert_stopped_denied(ctx1.report_physical_control(fact(1)), "report_physical_control");
    assert_stopped_denied(
        ctx1.emit_lifecycle(
            thing,
            node_path.clone(),
            schema.clone(),
            json!({ "state": "running" }),
            json!({ "state": "stopped" }),
        ),
        "emit_lifecycle",
    );
    assert_stopped_denied(ctx1.request(req()).await, "request");
    assert_stopped_denied(ctx1.request_for_caller(req()).await, "request_for_caller");
    assert_stopped_denied(
        ctx1.submit_for_caller(req()).await.map(|s| s.outcome),
        "submit_for_caller",
    );
    assert_stopped_denied(ctx1.preview_for_caller(req()), "preview_for_caller");
    assert_stopped_denied(
        ctx1.preview_batch(&req(), schema.clone(), json!({ "op": "ping" }), &[])
            .map(|_| ()),
        "preview_batch",
    );

    let other_grant = allow(&other_p, BusAction::Emit, "/other/**");
    assert_stopped_denied(ctx1.add_grant(other_grant.clone()), "add_grant");
    assert_stopped_denied(ctx1.revoke_grant(Uuid::nil()), "revoke_grant");
    assert_stopped_denied(ctx1.add_revoking_deny(other_grant), "add_revoking_deny");
    assert_stopped_denied(
        ctx1.revoke_all_for_principal(&other_p),
        "revoke_all_for_principal",
    );
    assert_stopped_denied(
        ctx1.mint_stream_token(
            GrantTarget::PathGlob(PathGlob::new("/worker/**").unwrap()),
            SchemaPattern::Any,
            60,
        ),
        "mint_stream_token",
    );

    let child_p = PrincipalId::new("/adapters/worker/child").unwrap();
    let child = Arc::new(ImmediateExitAdapter {
        manifest: base_manifest("child", &child_p, "/worker/child", false, vec![]),
        fail_with: None,
    });
    assert!(
        matches!(ctx1.spawn_child(child), Err(CoreError::Denied(_))),
        "stale gen1 must not spawn a child under gen2"
    );

    // Retained gen1 handler must NOT count toward request dispatch when gen2 has no handler.
    let caller_p = PrincipalId::new("/adapters/req-caller").unwrap();
    bus.grants().register_principal(
        caller_p.clone(),
        PrincipalKind::Adapter,
        SubscriberClass::Standard,
    );
    bus.grants()
        .add_grant(allow(&caller_p, BusAction::Request, "/worker/**"))
        .unwrap();
    bus.grants()
        .add_grant(allow(&caller_p, BusAction::Receive, "/worker/**"))
        .unwrap();
    let caller_req = Event::request(
        thing,
        node_path.clone(),
        schema.clone(),
        json!({ "op": "probe" }),
        10_000,
        caller_p,
        Origin::Adapter,
    );
    let outcome = timeout(Duration::from_secs(2), bus.request(caller_req))
        .await
        .expect("request hung on retained gen1 handler")
        .expect("request call failed");
    assert!(
        matches!(
            outcome.kind,
            EventKind::Rejection {
                reason: RejectionReason::NoRoute,
                ..
            }
        ),
        "expected NoRoute without a gen2 handler, got {:?}",
        outcome.kind
    );

    // Both pre-stop and post-restart gen1 subscriptions are closed and never receive gen2 events.
    let stale_sub = ctx1.subscribe(filter.clone(), DeliveryClass::Latest { capacity: 8 });
    let stale_obs = ctx1.subscribe_observer(filter.clone(), DeliveryClass::Latest { capacity: 8 });
    let live_obs = ctx2.subscribe_observer(filter, DeliveryClass::Latest { capacity: 8 });

    // Gen2 remains fully authoritative.
    ctx2.emit(fact(2)).expect("gen2 emit must succeed");
    assert!(
        timeout(Duration::from_secs(2), pre_stop_handler.recv())
            .await
            .expect("pre-stop handler did not close")
            .is_none()
    );
    assert!(
        timeout(Duration::from_secs(2), pre_stop_obs.recv())
            .await
            .expect("pre-stop observer did not close")
            .is_none()
    );
    assert!(stale_sub.recv().await.is_none());
    assert!(stale_obs.recv().await.is_none());
    let delivered = timeout(Duration::from_secs(2), live_obs.recv())
        .await
        .expect("live observer timed out")
        .expect("live observer closed");
    assert_eq!(delivered.event.payload, json!({ "gen": 2 }));

    let token = ctx2
        .mint_stream_token(
            GrantTarget::PathGlob(PathGlob::new("/worker/**").unwrap()),
            SchemaPattern::Any,
            60,
        )
        .expect("gen2 mint_stream_token must succeed");
    assert_eq!(token.grant_epoch, bus.grants().current_epoch(&principal));

    // Releasing gen1 must not disturb gen2's status or grants once TaskExited is processed.
    let _ = release_tx.send(true);
    timeout(Duration::from_secs(2), handle1.wait_for_exit())
        .await
        .expect("supervisor did not finish processing gen1 exit")
        .expect("gen1 exit monitor did not report processed exit");
    assert_eq!(supervisor.status(&principal), Some(AdapterStatus::Running));
    ctx2.emit(fact(3)).expect("gen2 still emits after gen1 exits");

    supervisor.shutdown_all();
}

#[tokio::test]
async fn emit_lifecycle_does_not_deadlock_and_publishes_stop_fact_once() {
    let bus = EventBus::new("lifecycle-fact");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let principal = PrincipalId::new("/adapters/life").unwrap();
    let observer = PrincipalId::new("/observers/life").unwrap();
    let schema = SchemaName::parse("life.state@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({ "type": "object" })))
        .unwrap();
    bus.grants()
        .add_grant(allow(&observer, BusAction::Receive, "/life/**"))
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/life/**").unwrap()),
            SchemaPattern::Exact(schema.clone()),
        ),
        DeliveryClass::Reliable { capacity: 16 },
    ));

    let (ctx_tx, mut ctx_rx) = mpsc::unbounded_channel();
    supervisor
        .start_root_adapter(Arc::new(CaptureAdapter {
            manifest: base_manifest(
                "life",
                &principal,
                "/life",
                false,
                vec![allow(&principal, BusAction::Emit, "/life/**")],
            ),
            ctx_tx,
            release: None,
        }))
        .unwrap();
    let ctx = ctx_rx.recv().await.expect("adapter started");
    let path = Path::new("/life/status").unwrap();
    let thing = ctx.register_thing(path.clone(), vec![schema.clone()], vec![]).unwrap();

    ctx.emit_lifecycle(
        thing,
        path.clone(),
        schema.clone(),
        json!({ "state": "running" }),
        json!({ "state": "stopped" }),
    )
    .expect("emit_lifecycle must succeed without deadlocking");

    let dup = ctx.emit_lifecycle(
        thing,
        path,
        schema,
        json!({ "state": "running" }),
        json!({ "state": "stopped" }),
    );
    assert!(matches!(dup, Err(CoreError::Adapter(_))), "{dup:?}");

    let first = sub.try_recv().expect("running fact delivered");
    assert_eq!(first.event.payload, json!({ "state": "running" }));

    assert!(supervisor.stop_adapter(&principal));
    let second = sub.try_recv().expect("stopped fact delivered");
    assert_eq!(second.event.payload, json!({ "state": "stopped" }));
    assert!(sub.try_recv().is_none());
}

#[tokio::test]
async fn natural_exit_followed_by_stop_or_shutdown_does_not_double_finish() {
    let bus = EventBus::new("no-double-finish");
    let supervisor = Supervisor::new(Arc::clone(&bus));

    let ok_p = PrincipalId::new("/adapters/exit-ok").unwrap();
    supervisor
        .start_root_adapter(Arc::new(ImmediateExitAdapter {
            manifest: base_manifest(
                "exit-ok",
                &ok_p,
                "/exit-ok",
                false,
                vec![allow(&ok_p, BusAction::Emit, "/exit-ok/**")],
            ),
            fail_with: None,
        }))
        .unwrap();
    assert_eq!(
        wait_until_not_running(&supervisor, &ok_p).await,
        Some(AdapterStatus::Stopped)
    );
    let epoch_ok = bus.grants().current_epoch(&ok_p);
    assert!(
        !supervisor.stop_adapter(&ok_p),
        "stop_adapter must return false for an already-finished launch"
    );
    assert_eq!(supervisor.status(&ok_p), None);
    assert_eq!(
        bus.grants().current_epoch(&ok_p),
        epoch_ok,
        "stop_adapter must not bump GrantEpoch a second time"
    );

    let err_p = PrincipalId::new("/adapters/exit-err").unwrap();
    supervisor
        .start_root_adapter(Arc::new(ImmediateExitAdapter {
            manifest: base_manifest(
                "exit-err",
                &err_p,
                "/exit-err",
                false,
                vec![allow(&err_p, BusAction::Emit, "/exit-err/**")],
            ),
            fail_with: Some("failed cleanly".into()),
        }))
        .unwrap();
    assert!(matches!(
        wait_until_not_running(&supervisor, &err_p).await,
        Some(AdapterStatus::Failed { .. })
    ));
    let epoch_err = bus.grants().current_epoch(&err_p);
    supervisor.shutdown_all();
    assert_eq!(supervisor.status(&err_p), None);
    assert_eq!(
        bus.grants().current_epoch(&err_p),
        epoch_err,
        "shutdown_all must not bump GrantEpoch a second time"
    );
}

struct SilentHandler {
    manifest: AdapterManifest,
    schema: SchemaName,
    ready_tx: mpsc::UnboundedSender<ThingId>,
    saw_req_tx: mpsc::UnboundedSender<()>,
}

#[async_trait]
impl Adapter for SilentHandler {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let thing = ctx.register_thing(
            Path::new("/target/lamp")?,
            vec![],
            vec![self.schema.clone()],
        )?;
        let sub = ctx.subscribe(
            RouteFilter::new(
                GrantTarget::PathGlob(PathGlob::new("/target/**")?),
                SchemaPattern::Exact(self.schema.clone()),
            ),
            DeliveryClass::Latest { capacity: 8 },
        );
        let _ = self.ready_tx.send(thing);
        tokio::select! {
            _ = shutdown.wait_for(|&stop| stop) => return Ok(()),
            Some(_) = sub.recv() => {
                let _ = self.saw_req_tx.send(());
            }
        }
        let _ = shutdown.wait_for(|&stop| stop).await;
        Ok(())
    }
}

#[tokio::test]
async fn in_flight_request_cancels_when_launch_stops() {
    let bus = EventBus::new("cancel-req");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let schema = SchemaName::parse("lamp.set@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({ "type": "object" })))
        .unwrap();

    let handler_p = PrincipalId::new("/adapters/handler").unwrap();
    let (ready_tx, mut ready_rx) = mpsc::unbounded_channel();
    let (saw_tx, mut saw_rx) = mpsc::unbounded_channel();
    supervisor
        .start_root_adapter(Arc::new(SilentHandler {
            manifest: base_manifest(
                "handler",
                &handler_p,
                "/target",
                false,
                vec![
                    allow(&handler_p, BusAction::Receive, "/target/**"),
                    allow(&handler_p, BusAction::Emit, "/target/**"),
                ],
            ),
            schema: schema.clone(),
            ready_tx,
            saw_req_tx: saw_tx,
        }))
        .unwrap();
    let thing = ready_rx.recv().await.expect("handler ready");

    let caller_p = PrincipalId::new("/adapters/caller").unwrap();
    let (ctx_tx, mut ctx_rx) = mpsc::unbounded_channel();
    supervisor
        .start_root_adapter(Arc::new(CaptureAdapter {
            manifest: base_manifest(
                "caller",
                &caller_p,
                "/caller",
                false,
                vec![
                    allow(&caller_p, BusAction::Request, "/target/**"),
                    allow(&caller_p, BusAction::Receive, "/target/**"),
                ],
            ),
            ctx_tx,
            release: None,
        }))
        .unwrap();
    let caller_ctx = ctx_rx.recv().await.expect("caller ready");

    let req = Event::request(
        thing,
        Path::new("/target/lamp").unwrap(),
        schema,
        json!({ "on": true }),
        10_000,
        caller_p.clone(),
        Origin::Adapter,
    );
    let req_task = tokio::spawn(async move { caller_ctx.request(req).await });
    timeout(Duration::from_secs(2), saw_rx.recv())
        .await
        .expect("handler did not receive request")
        .expect("handler channel closed");

    assert!(supervisor.stop_adapter(&caller_p));
    let res = timeout(Duration::from_secs(2), req_task)
        .await
        .expect("in-flight request did not cancel on stop")
        .expect("request task panicked");
    assert_stopped_denied(res, "in-flight request");

    supervisor.shutdown_all();
}

#[tokio::test]
async fn flow_exits_when_shutdown_sender_is_dropped_without_signal() {
    let bus = EventBus::new("flow-shutdown-drop");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let flow_p = PrincipalId::new("/flows/noop").unwrap();
    let schema = SchemaName::parse("raw.reading@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({ "type": "object" })))
        .unwrap();

    // 1. Direct Flow::run with a dropped watch::Sender whose value stays `false`.
    let host_p = PrincipalId::new("/adapters/flow-host").unwrap();
    let (ctx_tx, mut ctx_rx) = mpsc::unbounded_channel();
    supervisor
        .start_root_adapter(Arc::new(CaptureAdapter {
            manifest: base_manifest(
                "flow-host",
                &host_p,
                "/flow-host",
                false,
                vec![allow(&host_p, BusAction::Receive, "/raw/**")],
            ),
            ctx_tx,
            release: None,
        }))
        .unwrap();
    let ctx = ctx_rx.recv().await.expect("host started");

    let flow = Arc::new(Flow::new(
        base_manifest(
            "noop",
            &flow_p,
            "/flows/noop",
            false,
            vec![allow(&flow_p, BusAction::Receive, "/raw/**")],
        ),
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/raw/**").unwrap()),
            SchemaPattern::Exact(schema),
        ),
        DeliveryClass::Latest { capacity: 8 },
        |_| Vec::new(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let flow_for_task = Arc::clone(&flow);
    let handle = tokio::spawn(async move { flow_for_task.run(ctx, shutdown_rx).await });
    // Drop without sending `true`: `changed()` yields `Err(RecvError)` while borrowed value is `false`.
    drop(shutdown_tx);
    let outcome = timeout(Duration::from_secs(2), handle)
        .await
        .expect("Flow::run hung or busy-spun after shutdown sender was dropped")
        .expect("Flow::run panicked");
    assert!(outcome.is_ok(), "{outcome:?}");

    // 2. Dropping the last Arc<Supervisor> without calling shutdown_all() cleans up grants.
    supervisor.start_root_adapter(flow).unwrap();
    assert!(bus.grants().is_principal_registered(&flow_p));
    drop(supervisor);
    assert!(!bus.grants().is_principal_registered(&flow_p));
}

#[tokio::test]
async fn stop_adapter_does_not_deadlock_with_held_shutdown_borrow() {
    let bus = EventBus::new("stop-borrow-inversion");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let principal = PrincipalId::new("/adapters/borrower").unwrap();
    let schema = SchemaName::parse("borrower.state@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({ "type": "object" })))
        .unwrap();

    let (ready_tx, mut ready_rx) = mpsc::unbounded_channel();
    let handle = supervisor
        .start_root_adapter(Arc::new(CaptureShutdownAdapter {
            manifest: base_manifest(
                "borrower",
                &principal,
                "/borrower",
                false,
                vec![allow(&principal, BusAction::Emit, "/borrower/**")],
            ),
            ready_tx,
        }))
        .unwrap();
    let (ctx, shutdown_rx) = ready_rx.recv().await.expect("adapter started");
    let node_path = Path::new("/borrower/node").unwrap();
    let thing = ctx
        .register_thing(node_path.clone(), vec![schema.clone()], vec![])
        .unwrap();
    let fact = Event::fact(
        thing,
        node_path,
        schema,
        json!({ "ok": true }),
        principal.clone(),
        Origin::Adapter,
    );

    // Hold a watch::Ref across stop_adapter + ctx.emit without crossing an `.await`.
    let (stop_tx, stop_rx) = std::sync::mpsc::channel();
    let (emit_tx, emit_rx) = std::sync::mpsc::channel();
    let sup_for_stop = Arc::clone(&supervisor);
    let p_for_stop = principal.clone();

    let borrow = shutdown_rx.borrow();
    assert!(!*borrow);
    let stopper = std::thread::spawn(move || {
        let _ = stop_tx.send(sup_for_stop.stop_adapter(&p_for_stop));
    });

    // Wait until stop_adapter has atomically revoked the principal and moved on to
    // shutdown_tx.send(true), which must block on `borrow` with `entries` already released.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while bus.grants().is_principal_registered(&principal) {
        assert!(
            std::time::Instant::now() < deadline,
            "stop_adapter blocked on shutdown.borrow() before revoking the principal"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        stop_rx.try_recv().is_err(),
        "stop_adapter returned while shutdown.borrow() was still held"
    );

    // ctx.emit() acquires entries.read(); it must fail closed immediately rather than deadlock.
    let emitter = std::thread::spawn(move || {
        let _ = emit_tx.send(ctx.emit(fact));
    });
    let emit_res = emit_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("ctx.emit deadlocked against stop_adapter while shutdown.borrow() was held");
    assert_stopped_denied(emit_res, "emit while holding shutdown.borrow()");
    emitter.join().expect("emitter thread panicked");

    drop(borrow);
    let stopped = stop_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("stop_adapter did not finish after releasing shutdown.borrow()");
    assert!(stopped);
    stopper.join().expect("stopper thread panicked");

    timeout(Duration::from_secs(2), handle.wait_for_exit())
        .await
        .expect("adapter did not exit after stop_adapter")
        .expect("exit monitor did not report processed exit");
}

#[tokio::test]
async fn drop_last_supervisor_with_held_shutdown_borrow_does_not_deadlock() {
    let bus = EventBus::new("drop-borrow-self-deadlock");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let principal = PrincipalId::new("/adapters/drop-borrower").unwrap();
    let schema = SchemaName::parse("drop_borrower.state@1").unwrap();
    bus.schemas()
        .register(Schema::new(schema.clone(), json!({ "type": "object" })))
        .unwrap();

    let (ready_tx, mut ready_rx) = mpsc::unbounded_channel();
    let handle = supervisor
        .start_root_adapter(Arc::new(CaptureShutdownAdapter {
            manifest: base_manifest("drop-borrower", &principal, "/drop-borrower", false, vec![]),
            ready_tx,
        }))
        .unwrap();
    let (ctx, shutdown_rx) = timeout(Duration::from_secs(2), ready_rx.recv())
        .await
        .expect("adapter did not start")
        .expect("ready channel closed");
    let node_path = Path::new("/drop-borrower/node").unwrap();
    let thing = ctx
        .register_thing(node_path.clone(), vec![schema.clone()], vec![])
        .unwrap();
    let event = Event::fact(
        thing,
        node_path,
        schema,
        json!({ "ok": true }),
        principal.clone(),
        Origin::Adapter,
    );

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let bus_for_drop = Arc::clone(&bus);
    let p_for_drop = principal.clone();
    let dropper = std::thread::spawn(move || {
        let borrow = shutdown_rx.borrow();
        assert!(!*borrow);
        assert_eq!(Arc::strong_count(&supervisor), 1);
        drop(supervisor);
        assert!(!bus_for_drop.grants().is_principal_registered(&p_for_drop));
        assert!(!*borrow);
        assert!(shutdown_rx.has_changed().is_err());
        drop(borrow);
        let _ = done_tx.send(());
    });

    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("dropping last Arc<Supervisor> deadlocked while shutdown.borrow() was held");
    dropper.join().expect("dropper thread panicked");

    assert_stopped_denied(
        ctx.preview_for_caller(event),
        "preview_for_caller after supervisor drop",
    );
    let exit = timeout(Duration::from_secs(2), handle.wait_for_exit())
        .await
        .expect("adapter did not exit after supervisor drop");
    assert_eq!(exit, Err(ExitWaitError::SupervisorDropped));
}

#[test]
fn wait_for_exit_reports_monitor_cancellation_on_runtime_shutdown() {
    let bus = EventBus::new("exit-monitor-cancel");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let principal = PrincipalId::new("/adapters/cancelled").unwrap();
    let (ctx_tx, mut ctx_rx) = mpsc::unbounded_channel();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let handle = rt.block_on(async {
        let handle = supervisor
            .start_root_adapter(Arc::new(CaptureAdapter {
                manifest: base_manifest("cancelled", &principal, "/cancelled", false, vec![]),
                ctx_tx,
                release: None,
            }))
            .unwrap();
        let _ctx = timeout(Duration::from_secs(2), ctx_rx.recv())
            .await
            .expect("adapter did not start")
            .expect("ctx channel closed");
        handle
    });

    // Shutting down the runtime cancels the monitor task and drops its exit sender
    // without processing TaskExited.
    rt.shutdown_timeout(Duration::from_secs(2));

    assert_eq!(supervisor.status(&principal), Some(AdapterStatus::Running));
    assert!(bus.grants().is_principal_registered(&principal));

    let observer_rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let outcome = observer_rt.block_on(async {
        timeout(Duration::from_secs(2), handle.wait_for_exit())
            .await
            .expect("wait_for_exit hung after monitor cancellation")
    });
    assert_eq!(outcome, Err(ExitWaitError::MonitorClosed));

    supervisor.shutdown_all();
}
