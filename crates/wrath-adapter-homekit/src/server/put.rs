//! One ordered sequence of writes per accessory, sharing the controller's deadline.

use super::*;
use crate::mapper::{WrathWriteTarget, WriteResolution};
use tokio::task::JoinSet;
use tokio::time::Instant;

// Leave room for other controllers under the bus's per-principal pending request cap.
pub(super) const MAX_CONCURRENT_ACCESSORIES: usize = 16;

// Extra queue budget per additional ordinary accessory owned by the same adapter inside one
// batch. Half-duplex serial transports (such as Insteon at ~500 ms per Direct ACK, 2 s timeout)
// serialize concurrent writes behind one lock; a flat 5 s per-item deadline otherwise expires
// the tail of a large scene while the adapter is actively draining earlier writes.
pub(super) const BATCH_SIBLING_QUEUE_BUDGET_MS: u64 = 1_500;

struct PutBatch {
    state: Arc<BridgeState>,
    conn_id: Uuid,
    controller: VerifiedController,
    conn_cancel: CancellationToken,
    deadline: Instant,
    items: Vec<PutCharacteristicItem>,
    sibling_counts: HashMap<u64, usize>,
}

#[derive(Clone)]
enum WriteResponse {
    NoContent,
    ReadBack(Option<Value>),
}

type WriteResult = Result<WriteResponse, HapStatus>;

pub(super) async fn handle_put_characteristics(
    req: &HapHttpRequest,
    conn_id: Uuid,
    controller: &VerifiedController,
    state: &Arc<BridgeState>,
    conn_cancel: &CancellationToken,
) -> HapHttpResponse {
    if req.body.len() > MAX_CHARACTERISTICS_BODY_BYTES {
        return invalid_write_response();
    }
    let Ok(body) = serde_json::from_slice::<PutCharacteristicsBody>(&req.body) else {
        return invalid_write_response();
    };
    if body.characteristics.is_empty() || body.characteristics.len() > MAX_PUT_CHARACTERISTICS_ITEMS
    {
        return invalid_write_response();
    }

    let mut batch = PutBatch {
        state: state.clone(),
        conn_id,
        controller: controller.clone(),
        conn_cancel: conn_cancel.clone(),
        deadline: Instant::now() + state.config.put_total_timeout,
        items: body.characteristics,
        sibling_counts: HashMap::new(),
    };
    if let [item] = batch.items.as_slice() {
        return response(&batch.items, vec![batch.write(item).await]);
    }

    let mut groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    {
        let snapshot = state.snapshot.borrow().clone();
        for index in write_order(&snapshot.mapper, &batch.items) {
            groups
                .entry(batch.items[index].aid)
                .or_default()
                .push(index);
        }
        batch.sibling_counts = sibling_write_counts(state, &snapshot.mapper, &groups, &batch.items);
    }

    // Only the parent fills response slots. A failed task leaves its slots failed,
    // and dropping the handler aborts all outstanding accessory tasks.
    let batch = Arc::new(batch);
    let mut statuses = vec![Err(HapStatus::ServiceCommunicationFailure); batch.items.len()];
    let mut groups = groups.into_values();
    let mut tasks = JoinSet::new();
    loop {
        while tasks.len() < MAX_CONCURRENT_ACCESSORIES {
            let Some(indices) = groups.next() else { break };
            let batch = batch.clone();
            tasks.spawn(async move {
                let mut results = Vec::with_capacity(indices.len());
                for index in indices {
                    results.push((index, batch.write(&batch.items[index]).await));
                }
                results
            });
        }
        match tasks.join_next().await {
            Some(Ok(results)) => {
                for (index, result) in results {
                    statuses[index] = result;
                }
            }
            Some(Err(err)) => warn!(%err, "Apple Home accessory write task stopped"),
            None => break,
        }
    }
    response(&batch.items, statuses)
}

enum RequestKind {
    Ordinary,
    Protected,
    DirectDoor,
}

fn sibling_write_counts(
    state: &BridgeState,
    mapper: &BridgeMapper,
    groups: &BTreeMap<u64, Vec<usize>>,
    items: &[PutCharacteristicItem],
) -> HashMap<u64, usize> {
    let write_aids: Vec<u64> = groups
        .iter()
        .filter(|(_, indices)| indices.iter().any(|&i| items[i].value.is_some()))
        .map(|(&aid, _)| aid)
        .collect();
    if write_aids.len() < 2 {
        return HashMap::new();
    }
    let Some(session) = state.scoped_session() else {
        return HashMap::new();
    };
    let mut aid_owners = Vec::with_capacity(write_aids.len());
    let mut owner_counts: BTreeMap<wrath_adapter_sdk::wrath_core::PrincipalId, usize> =
        BTreeMap::new();
    for aid in write_aids {
        let Some(owner) = mapper
            .thing_id_for_aid(aid)
            .and_then(|id| session.thing_record(id))
            .and_then(|record| record.owner)
        else {
            continue;
        };
        *owner_counts.entry(owner.clone()).or_insert(0) += 1;
        aid_owners.push((aid, owner));
    }
    aid_owners
        .into_iter()
        .filter_map(|(aid, owner)| {
            let count = owner_counts[&owner];
            (count > 1).then_some((aid, count))
        })
        .collect()
}

impl PutBatch {
    fn remaining_ms(&self) -> u64 {
        let ms = self
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        ms.max(1)
    }

    fn ordinary_deadline_ms(&self, aid: u64) -> u64 {
        let base = self.state.config.request_deadline_ms.max(1);
        let siblings = self.sibling_counts.get(&aid).copied().unwrap_or(1);
        let per_sibling = BATCH_SIBLING_QUEUE_BUDGET_MS.min(base);
        let extra = (siblings.saturating_sub(1) as u64).saturating_mul(per_sibling);
        base.saturating_add(extra)
            .min(self.remaining_ms())
            .clamp(1, wrath_adapter_sdk::wrath_core::MAX_REQUEST_DEADLINE_MS)
    }

    async fn acquire(&self, limit: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, HapStatus> {
        tokio::select! {
            biased;
            _ = self.conn_cancel.cancelled() => Err(HapStatus::InsufficientPrivileges),
            _ = tokio::time::sleep_until(self.deadline) => Err(HapStatus::OperationTimedOut),
            permit = limit.clone().acquire_owned() => permit.map_err(|_| HapStatus::ResourceBusy),
        }
    }

    async fn permits(
        &self,
        event: &Event,
        protected: bool,
    ) -> Result<(OwnedSemaphorePermit, Option<OwnedSemaphorePermit>), HapStatus> {
        let state = &self.state;
        if !protected {
            let slot = self.acquire(&state.put_concurrency).await?;
            // Policy can also require approval for an ordinary device. Check it
            // after waiting for a slot, as close to dispatch as possible.
            if !state.ctx.would_ask(event.clone(), false) {
                return Ok((slot, None));
            }
        }
        // Never occupy ordinary slots while waiting behind a pending approval.
        let gate = self.acquire(&state.protected_put_gate).await?;
        let slot = self.acquire(&state.put_concurrency).await?;
        Ok((slot, Some(gate)))
    }

    fn check_session(&self) -> Result<(), HapStatus> {
        let state = &self.state;
        if self.conn_cancel.is_cancelled() || state.store.get_pairing(&self.controller.id).is_none()
        {
            return Err(HapStatus::InsufficientPrivileges);
        }
        if Instant::now() >= self.deadline {
            return Err(HapStatus::OperationTimedOut);
        }
        Ok(())
    }

    fn check_value(
        &self,
        item: &PutCharacteristicItem,
        snapshot: &Snapshot,
    ) -> Result<bool, HapStatus> {
        // A placeholder can accept subscriptions before its first live value arrives.
        if item.value.is_some() && snapshot.mapper.is_hydrating(item.aid) {
            return Err(HapStatus::ServiceCommunicationFailure);
        }
        let protected = snapshot.mapper.requires_timed_write(item.aid, item.iid)?;
        // An explicit pid is a claim of presence even on ordinary writes.
        if (protected || item.pid.is_some())
            && !self.state.timed_write_allows(self.conn_id, item.pid)
        {
            return Err(HapStatus::InvalidValueInRequest);
        }
        Ok(protected)
    }

    fn prepare(
        &self,
        item: &PutCharacteristicItem,
    ) -> Result<Option<(WrathWriteTarget, RequestKind)>, HapStatus> {
        self.check_session()?;
        let state = &self.state;
        let conn_id = self.conn_id;
        let snapshot = state.snapshot.borrow().clone();
        if let Some(enabled) = item.ev {
            if !snapshot.mapper.supports_events(item.aid, item.iid)? {
                return Err(HapStatus::NotificationNotSupported);
            }
            state.set_subscription(conn_id, item.aid, item.iid, enabled);
        }
        let Some(value) = &item.value else {
            return Ok(None);
        };
        let protected = self.check_value(item, &snapshot)?;
        let target = match snapshot.mapper.resolve_write(item.aid, item.iid, value) {
            WriteResolution::TransitionRead | WriteResolution::NoOp => return Ok(None),
            WriteResolution::Identify { aid, thing_id } => {
                state.emit_identify_event(aid, thing_id);
                return Ok(None);
            }
            WriteResolution::Error(status) => return Err(status),
            WriteResolution::WrathRequest(target) => target,
        };
        let single_write = self.items.len() == 1;
        let direct_door = protected
            && single_write
            && state.config.allow_critical_control
            && snapshot
                .mapper
                .find_characteristic(target.thing_id, hap_uuid::TARGET_DOOR_STATE)
                == Some((item.aid, item.iid));
        let kind = if direct_door {
            RequestKind::DirectDoor
        } else if protected {
            RequestKind::Protected
        } else {
            RequestKind::Ordinary
        };
        Ok(Some((target, kind)))
    }

    fn check_dispatch(
        &self,
        item: &PutCharacteristicItem,
        event: &Event,
        protected: bool,
    ) -> Result<(), HapStatus> {
        // A permit wait must not extend a timed write or revive a removed pairing.
        self.check_session()?;
        let snapshot = self.state.snapshot.borrow().clone();
        if self.check_value(item, &snapshot)? != protected {
            return Err(HapStatus::ServiceCommunicationFailure);
        }
        // A silent unmount can race the last discovery snapshot.
        if self
            .state
            .scoped_session()
            .and_then(|session| session.resolve_path(&event.path))
            != Some(event.thing_id)
        {
            return Err(HapStatus::ServiceCommunicationFailure);
        }
        Ok(())
    }

    async fn write(&self, item: &PutCharacteristicItem) -> WriteResult {
        let prepared = self.prepare(item).inspect_err(|status| {
            warn!(
                aid = item.aid,
                iid = item.iid,
                ?status,
                code = status.as_i32(),
                "Apple Home write to {}.{} stopped before dispatch: {status:?} ({})",
                item.aid,
                item.iid,
                status.as_i32()
            );
        })?;
        let Some((target, kind)) = prepared else {
            return Ok(WriteResponse::NoContent);
        };
        let state = &self.state;
        let conn_id = self.conn_id;
        let protected = !matches!(kind, RequestKind::Ordinary);
        let deadline_ms = if protected {
            state
                .config
                .request_deadline_ms
                .max(state.config.critical_request_deadline_ms)
        } else {
            self.ordinary_deadline_ms(item.aid)
        };
        let mut event = Event::request(
            target.thing_id,
            target.path.clone(),
            target.request_schema.clone(),
            target.payload,
            deadline_ms,
            state.ctx.principal().clone(),
            Origin::Adapter,
        );
        let (slot, gate) = self.permits(&event, protected).await?;
        self.check_dispatch(item, &event, protected)?;
        // The deadline starts now, after any wait for a permit.
        event.timestamp = wrath_adapter_sdk::wrath_core::monotonic_utc_now();
        if !protected {
            if let EventKind::Request { deadline_ms, .. } = &mut event.kind {
                *deadline_ms = (*deadline_ms).min(self.remaining_ms());
            }
        }
        tracing::info!(
            path = %target.path, schema = %target.request_schema, protected,
            aid = item.aid, iid = item.iid,
            "Apple Home write to {} ({}, protected={protected})",
            target.path, target.request_schema
        );
        if let Some(cid) = event.correlation_id() {
            // Keep suppression after completion: the observer may receive the response later.
            state.record_originator(cid, conn_id);
        }
        let mut rejected = false;
        let result = tokio::select! {
            biased;
            _ = self.conn_cancel.cancelled() => Err(HapStatus::InsufficientPrivileges),
            _ = tokio::time::sleep_until(self.deadline) => Err(HapStatus::OperationTimedOut),
            result = async {
                let reply = if let Some(gate) = gate {
                    let direct_door = matches!(kind, RequestKind::DirectDoor);
                    let Some(reply) = self.protected_request(event, direct_door, (slot, gate)).await else {
                        // The snapshot still holds the last confirmed target. Acknowledge
                        // the requested target without changing the reported door state.
                        return Ok(if item.r.unwrap_or(false) {
                            WriteResponse::ReadBack(item.value.clone())
                        } else {
                            WriteResponse::NoContent
                        });
                    };
                    reply
                } else {
                    let _slot = slot;
                    state.ctx.request(event).await
                };
                rejected = matches!(&reply, Ok(Event { kind: EventKind::Rejection { .. }, .. }));
                let reply = write_reply(reply)?;
                state.submit(Command::Event(reply, Some(conn_id))).await?;
                let momentary = state.snapshot.borrow().mapper.is_momentary(item.aid, item.iid);
                if momentary {
                    // A scene switch was pressed: show it ready again everywhere, the
                    // writer included, so Apple Home never leaves a scene "On".
                    state.broadcast_characteristic_updates(
                        &[(item.aid, item.iid, Value::Bool(false))],
                        None,
                    );
                }
                if item.r.unwrap_or(false) {
                    let value = state.snapshot.borrow().mapper
                        .read_characteristic(item.aid, item.iid).ok();
                    Ok(WriteResponse::ReadBack(value))
                } else {
                    Ok(WriteResponse::NoContent)
                }
            } => result,
        };
        if let Err(status) = &result {
            let message = match status {
                HapStatus::OperationTimedOut
                    if protected && !state.config.allow_critical_control =>
                {
                    "Protected Apple Home write timed out and may be waiting in Wrath Approvals"
                }
                HapStatus::OperationTimedOut if protected => "Protected Apple Home write timed out",
                _ if rejected => "Wrath rejected an Apple Home write",
                _ => "Apple Home write failed",
            };
            warn!(
                path = %target.path, schema = %target.request_schema, protected, rejected,
                aid = item.aid, iid = item.iid, ?status, code = status.as_i32(),
                "{message} on {} ({}.{}): {status:?} ({})",
                target.path, item.aid, item.iid, status.as_i32()
            );
        }
        result
    }

    /// Approval and confirmation must outlive the bridge's wait. Only a single
    /// direct garage target can be acknowledged before its confirmation arrives.
    async fn protected_request(
        &self,
        event: Event,
        direct_door: bool,
        permits: (OwnedSemaphorePermit, OwnedSemaphorePermit),
    ) -> Option<Result<Event, CoreError>> {
        let ctx = self.state.ctx.clone();
        let door = event.thing_id;
        let ack = if direct_door && !ctx.would_ask(event.clone(), false) {
            Instant::now()
                .checked_add(self.state.config.garage_target_ack_wait)
                .filter(|at| *at < self.deadline)
        } else {
            None
        };
        // The bus request can outlive the HAP deadline, disconnect or early ack.
        // Keep both permits until the request itself finishes.
        let mut pending = tokio::spawn(async move {
            let _permits = permits;
            ctx.request(event).await
        });
        let joined = if let Some(at) = ack {
            let Ok(joined) = tokio::time::timeout_at(at, &mut pending).await else {
                tokio::spawn(finish_garage_write(
                    self.state.clone(),
                    door,
                    self.conn_id,
                    pending,
                ));
                return None;
            };
            joined
        } else {
            pending.await
        };
        Some(joined.unwrap_or_else(|err| {
            Err(CoreError::Adapter(format!(
                "the request task stopped: {err}"
            )))
        }))
    }
}

async fn finish_garage_write(
    state: Arc<BridgeState>,
    door: ThingId,
    conn_id: Uuid,
    pending: JoinHandle<Result<Event, CoreError>>,
) {
    let result = pending
        .await
        .map_err(|_| HapStatus::ServiceCommunicationFailure)
        .and_then(write_reply);
    let command = match result {
        Ok(reply) => Command::Event(reply, Some(conn_id)),
        Err(status) => {
            warn!(
                ?door,
                ?status,
                "Garage door did not confirm an acknowledged Apple Home write"
            );
            Command::ReconcileDoor(door)
        }
    };
    let _ = state.submit(command).await;
}

fn response(items: &[PutCharacteristicItem], statuses: Vec<WriteResult>) -> HapHttpResponse {
    let any_error = statuses.iter().any(Result::is_err);
    if !any_error
        && statuses
            .iter()
            .all(|result| matches!(result, Ok(WriteResponse::NoContent)))
    {
        return HapHttpResponse::no_content();
    }
    let entries: Vec<_> = items
        .iter()
        .zip(statuses)
        .map(|(item, result)| match result {
            Ok(WriteResponse::NoContent) => write_status(item, HapStatus::Success, None),
            Ok(WriteResponse::ReadBack(value)) => write_status(item, HapStatus::Success, value),
            Err(status) => write_status(item, status, None),
        })
        .collect();
    let body = json!({ "characteristics": entries });
    if any_error {
        HapHttpResponse::multi_status_json(&body)
    } else {
        HapHttpResponse::ok_json(&body)
    }
}

/// One HAP per-item status entry (HAP R2 Section 6.7.2).
fn write_status(item: &PutCharacteristicItem, status: HapStatus, value: Option<Value>) -> Value {
    let mut entry = json!({
        "aid": item.aid,
        "iid": item.iid,
        "status": status.as_i32(),
    });
    if let Some(rv) = value {
        entry["value"] = rv;
    }
    entry
}
