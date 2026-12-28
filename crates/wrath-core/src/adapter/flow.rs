//! Clean-room functional [`Flow`] helper and shared shutdown waiter.

use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::watch;

use super::lifecycle::{ExitSignal, ExitWaitError};
use super::{Adapter, AdapterContext, AdapterManifest};
use crate::error::CoreError;
use crate::event::Event;
use crate::route::{DeliveryClass, RouteFilter};

/// Waits until shutdown is requested (`true`) or the supervisor drops the sender.
pub async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|&stop| stop).await;
}

/// Waits until a launch's exit monitor explicitly reports completion, distinguishing
/// sender closure (monitor cancellation) from a processed exit.
pub(super) async fn wait_for_exit(
    mut exited: watch::Receiver<Option<ExitSignal>>,
) -> Result<(), ExitWaitError> {
    let observed = exited.wait_for(Option::is_some).await.ok().and_then(|s| *s);
    match observed {
        Some(ExitSignal::Processed) => Ok(()),
        Some(ExitSignal::SupervisorDropped) => Err(ExitWaitError::SupervisorDropped),
        None => Err(ExitWaitError::MonitorClosed),
    }
}

/// Pure reducer function mapping an incoming `Event` to zero or more output `Event`s.
pub type FlowReducer = Arc<dyn Fn(&Event) -> Vec<Event> + Send + Sync>;

/// Clean-room functional Flow helper: a pure reducer `Fn(&Event) -> Vec<Event>` running
/// as a standard `Adapter` over `Route`s.
pub struct Flow {
    manifest: AdapterManifest,
    filter: RouteFilter,
    delivery: DeliveryClass,
    reducer: FlowReducer,
}

impl Flow {
    pub fn new<F>(
        manifest: AdapterManifest,
        filter: RouteFilter,
        delivery: DeliveryClass,
        reducer: F,
    ) -> Self
    where
        F: Fn(&Event) -> Vec<Event> + Send + Sync + 'static,
    {
        Self {
            manifest,
            filter,
            delivery,
            reducer: Arc::new(reducer),
        }
    }
}

#[async_trait]
impl Adapter for Flow {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let sub = ctx.subscribe_observer(self.filter.clone(), self.delivery);
        loop {
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => break,
                maybe_delivery = sub.recv() => {
                    let Some(delivery) = maybe_delivery else {
                        break;
                    };
                    let incoming = delivery.event;
                    let outputs = (self.reducer)(&incoming);
                    for mut out in outputs {
                        if out.causality.caused_by.is_none() {
                            out.causality.trace_id = incoming.causality.trace_id;
                            out.causality.caused_by = Some(incoming.id);
                            out.causality.hop_count = incoming.causality.hop_count;
                            out.causality.visited_buses = incoming.causality.visited_buses.clone();
                        }
                        out.provenance = out.provenance.merge_parent(&incoming.provenance);
                        let _ = ctx.emit(out);
                    }
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                }
            }
        }
        Ok(())
    }
}
