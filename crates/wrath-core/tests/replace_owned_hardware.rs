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
use tokio::sync::{mpsc, watch};
use uuid::Uuid;
use wrath_core::kernel::KernelPathState;
use wrath_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, EventBus, Path, PrincipalId,
    PrincipalKind, SubscriberClass, Supervisor, ThingId,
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
