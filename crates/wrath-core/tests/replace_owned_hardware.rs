//! Replacing hardware is for the Thing's owner only (ADR 0023).
//!
//! - `KernelPathState::replace_owned_hardware` (pure) refuses a Thing with another owner or
//!   none, exactly as `unmount_owned_path` does, and leaves its identity alone.
//! - `AdapterContext::replace_hardware`: an adapter holding `/zones` cannot rotate the
//!   identity of a Thing another adapter registered at `/zones/child/dev`, and can still
//!   replace its own.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;
use wrath_core::kernel::{step, KernelInput, KernelPathState, KernelState};
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, BusAction, CoreError, Event, EventBus, Grant,
    GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId, PrincipalKind, Schema,
    SchemaName, SchemaPattern, SubscriberClass, Supervisor, ThingId,
};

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
fn replace_owned_hardware_refuses_someone_elses_thing() {
    let mut state = KernelPathState::new();
    let parent = principal("/adapters/home");
    let child = principal("/adapters/child");
    state
        .register(
            p("/zones/own"),
            vec![],
            vec![],
            Some(parent.clone()),
            id(1),
            t0(),
        )
        .unwrap();
    state
        .register(
            p("/zones/child/dev"),
            vec![],
            vec![],
            Some(child.clone()),
            id(2),
            t0(),
        )
        .unwrap();
    state
        .register(p("/zones/unowned"), vec![], vec![], None, id(3), t0())
        .unwrap();

    for path in ["/zones/child/dev", "/zones/unowned"] {
        assert!(
            matches!(
                state.replace_owned_hardware(&p(path), &parent, Uuid::from_u128(10), t0()),
                Err(CoreError::Denied(_))
            ),
            "{path}"
        );
    }
    assert!(matches!(
        state.replace_owned_hardware(&p("/zones/missing"), &parent, Uuid::from_u128(10), t0()),
        Err(CoreError::PathNotFound(_))
    ));
    assert_eq!(state.resolve(&p("/zones/child/dev")), Some(id(2)));
    assert_eq!(state.resolve(&p("/zones/unowned")), Some(id(3)));

    let own = state
        .replace_owned_hardware(&p("/zones/own"), &parent, Uuid::from_u128(11), t0())
        .unwrap();
    assert_eq!(own.previous_id, id(1));
    assert_eq!(state.resolve(&p("/zones/own")), Some(own.new_id));

    let theirs = state
        .replace_owned_hardware(&p("/zones/child/dev"), &child, Uuid::from_u128(12), t0())
        .unwrap();
    assert_eq!(theirs.previous_id, id(2));
    assert_eq!(state.resolve(&p("/zones/child/dev")), Some(theirs.new_id));
}

/// Holds `/zones`, registers `/zones/own`, then tries to replace each requested path and
/// reports every result back.
struct Parent {
    manifest: AdapterManifest,
    requests: tokio::sync::Mutex<Option<mpsc::Receiver<Path>>>,
    results: mpsc::Sender<Result<ThingId, CoreError>>,
    mounted: mpsc::Sender<ThingId>,
}

#[async_trait]
impl Adapter for Parent {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let thing = ctx.register_thing(p("/zones/own"), vec![], vec![])?;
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
                    let result = ctx.replace_hardware(&path).map(|r| r.new_id);
                    let _ = self.results.send(result).await;
                }
            }
        }
    }
}

#[tokio::test]
async fn a_parent_prefix_cannot_replace_a_child_adapters_thing() {
    let bus = EventBus::new("replace-owned");
    let supervisor = Supervisor::new(Arc::clone(&bus));
    let parent = principal("/adapters/home");
    let child = principal("/adapters/child");
    let child_thing = bus
        .paths()
        .register_owned(p("/zones/child/dev"), vec![], vec![], child.clone())
        .unwrap();

    let (requests_tx, requests) = mpsc::channel(4);
    let (results_tx, mut results) = mpsc::channel(4);
    let (mounted_tx, mut mounted) = mpsc::channel(1);
    let adapter = Arc::new(Parent {
        manifest: AdapterManifest {
            name: "home".to_string(),
            version: "0.1.0".to_string(),
            principal: parent.clone(),
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: p("/zones"),
            is_policy_adapter: false,
            schemas_emitted: vec![],
            schemas_accepted: vec![],
            bus_grants: vec![],
            sandbox: vec![],
        },
        requests: tokio::sync::Mutex::new(Some(requests)),
        results: results_tx,
        mounted: mounted_tx,
    });
    supervisor.start_root_adapter(adapter).unwrap();
    let own = tokio::time::timeout(Duration::from_secs(5), mounted.recv())
        .await
        .expect("the adapter mounts its Thing")
        .expect("mounted");

    requests_tx.send(p("/zones/child/dev")).await.unwrap();
    let refused = tokio::time::timeout(Duration::from_secs(5), results.recv())
        .await
        .expect("answered")
        .expect("open");
    assert!(matches!(refused, Err(CoreError::Denied(_))), "{refused:?}");
    assert_eq!(
        bus.paths().resolve(&p("/zones/child/dev")),
        Some(child_thing)
    );
    assert_eq!(bus.paths().owner_of(child_thing), Some(child));

    requests_tx.send(p("/zones/own")).await.unwrap();
    let replaced = tokio::time::timeout(Duration::from_secs(5), results.recv())
        .await
        .expect("answered")
        .expect("open")
        .expect("the owner replaces its own Thing");
    assert_ne!(replaced, own);
    assert_eq!(bus.paths().resolve(&p("/zones/own")), Some(replaced));

    supervisor.stop_adapter(&parent);
}

#[test]
fn unmounted_thing_cannot_be_aliased_via_bus_or_kernel_step_to_hijack_path() {
    let owner_a = principal("/adapters/a");
    let owner_b = principal("/adapters/b");
    let unprivileged = principal("/adapters/unprivileged");
    let a = p("/a");
    let b = p("/b");

    // EventBus shell path: even with Mount grants on both the unmounted Thing and /**,
    // aliasing fails with ThingNotFound and leaves owner_b's mount at /a untouched.
    let bus = EventBus::new("no-alias-hijack");
    let id_a = bus
        .paths()
        .register_owned(a.clone(), vec![], vec![], owner_a.clone())
        .unwrap();
    bus.paths().unmount(&a).unwrap();
    let id_b = bus
        .paths()
        .register_owned(a.clone(), vec![], vec![], owner_b.clone())
        .unwrap();
    assert_ne!(id_a, id_b);

    // Without grants, the caller still receives ThingNotFound rather than a Denied message
    // referencing the stale primary path now owned by owner_b.
    assert_eq!(
        bus.mount_alias_as(&unprivileged, id_a, b.clone()),
        Err(CoreError::ThingNotFound(id_a.to_string()))
    );

    for target in [GrantTarget::Thing(id_a), GrantTarget::PathGlob(PathGlob::any())] {
        bus.grants()
            .add_grant(Grant::new(
                owner_a.clone(),
                BusAction::Mount,
                target,
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    assert_eq!(
        bus.mount_alias_as(&owner_a, id_a, b.clone()),
        Err(CoreError::ThingNotFound(id_a.to_string()))
    );
    assert_eq!(
        bus.paths().replace_owned_hardware(&b, &owner_a),
        Err(CoreError::PathNotFound(b.to_string()))
    );
    assert_eq!(bus.paths().resolve(&a), Some(id_b));
    assert_eq!(bus.paths().owner_of(id_b), Some(owner_b.clone()));
    assert_eq!(bus.paths().resolve(&b), None);

    // Pure kernel::step path: MountAlias and ReplaceHardware behave identically, and
    // KernelInput::Unmount consumes retained-eviction effects only on the last mount.
    let mut state = KernelState::new("no-alias-hijack-pure", 42, t0());
    let reading = SchemaName::parse("sensor.reading@1").unwrap();
    state
        .schemas_mut()
        .register(
            Schema::new(reading.clone(), json!({}))
                .with_retained(true)
                .with_ephemeral(false),
        )
        .unwrap();
    for (who, action) in [
        (&owner_a, BusAction::Mount),
        (&owner_a, BusAction::Emit),
        (&owner_b, BusAction::Emit),
    ] {
        state
            .grants_mut()
            .add_grant(
                Grant::new(
                    who.clone(),
                    action,
                    GrantTarget::PathGlob(PathGlob::any()),
                    SchemaPattern::Any,
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ),
                t0(),
            )
            .unwrap();
    }
    let emit_reading = |state: &mut KernelState,
                        thing_id: ThingId,
                        path: &Path,
                        emitter: &PrincipalId,
                        value: i64| {
        let mut event = Event::fact(
            thing_id,
            path.clone(),
            reading.clone(),
            json!({ "value": value }),
            emitter.clone(),
            Origin::Adapter,
        );
        event.timestamp = t0();
        step(state, KernelInput::Emit { event }, t0()).unwrap();
    };

    let a_alias = p("/a-alias");
    let other = p("/other");
    step(
        &mut state,
        KernelInput::MountThing {
            path: a.clone(),
            schemas_emitted: vec![reading.clone()],
            schemas_accepted: vec![],
            owner: Some(owner_a.clone()),
        },
        t0(),
    )
    .unwrap();
    let pure_a = state.paths().resolve(&a).unwrap();
    step(
        &mut state,
        KernelInput::MountAlias {
            principal: owner_a.clone(),
            thing_id: pure_a,
            destination: a_alias.clone(),
        },
        t0(),
    )
    .unwrap();
    step(
        &mut state,
        KernelInput::MountThing {
            path: other.clone(),
            schemas_emitted: vec![reading.clone()],
            schemas_accepted: vec![],
            owner: Some(owner_b.clone()),
        },
        t0(),
    )
    .unwrap();
    let pure_other = state.paths().resolve(&other).unwrap();

    emit_reading(&mut state, pure_a, &a, &owner_a, 1);
    emit_reading(&mut state, pure_other, &other, &owner_b, 2);
    assert_eq!(
        state.retained_event(pure_a, &reading).unwrap().payload,
        json!({ "value": 1 })
    );
    assert_eq!(
        state.retained_event(pure_other, &reading).unwrap().payload,
        json!({ "value": 2 })
    );

    // Partial unmount keeps pure_a's retained state (and owner_b's) intact.
    step(&mut state, KernelInput::Unmount { path: a_alias }, t0()).unwrap();
    assert!(state.paths().has_mounts(pure_a));
    assert_eq!(
        state.retained_event(pure_a, &reading).unwrap().payload,
        json!({ "value": 1 })
    );
    assert_eq!(
        state.retained_event(pure_other, &reading).unwrap().payload,
        json!({ "value": 2 })
    );

    // Last unmount evicts pure_a's retained state while leaving owner_b's untouched.
    step(&mut state, KernelInput::Unmount { path: a.clone() }, t0()).unwrap();
    assert!(!state.paths().has_mounts(pure_a));
    assert!(state.retained_event(pure_a, &reading).is_none());
    assert!(!state.retained().contains_key(&pure_a));
    assert_eq!(
        state.retained_event(pure_other, &reading).unwrap().payload,
        json!({ "value": 2 })
    );

    step(
        &mut state,
        KernelInput::MountThing {
            path: a.clone(),
            schemas_emitted: vec![reading.clone()],
            schemas_accepted: vec![],
            owner: Some(owner_b.clone()),
        },
        t0(),
    )
    .unwrap();
    let pure_b = state.paths().resolve(&a).unwrap();
    assert_ne!(pure_a, pure_b);
    emit_reading(&mut state, pure_b, &a, &owner_b, 3);

    assert_eq!(
        step(
            &mut state,
            KernelInput::MountAlias {
                principal: owner_a,
                thing_id: pure_a,
                destination: b.clone(),
            },
            t0(),
        ),
        Err(CoreError::ThingNotFound(pure_a.to_string()))
    );
    assert_eq!(
        step(&mut state, KernelInput::ReplaceHardware { path: b.clone() }, t0()),
        Err(CoreError::PathNotFound(b.to_string()))
    );
    assert_eq!(state.paths().resolve(&a), Some(pure_b));
    assert_eq!(state.paths().owner_of(pure_b), Some(owner_b));
    assert_eq!(state.paths().resolve(&b), None);
    assert!(state.retained_event(pure_a, &reading).is_none());
    assert_eq!(
        state.retained_event(pure_b, &reading).unwrap().payload,
        json!({ "value": 3 })
    );
    assert_eq!(
        state.retained_event(pure_other, &reading).unwrap().payload,
        json!({ "value": 2 })
    );
}
