//! Sealed, pure state machines for routine screen UI state and per-flow optimistic mutations.
//!
//! Every routine mutation (`create`, `toggle`, `update`, `rename`, `delete`) is serialized in a
//! per-flow lane and correlated by a monotonic [`FlowReqId`]. Concurrent or out-of-order replies
//! and unsolicited SSE events cannot overwrite a confirmed rollback snapshot or settle another
//! request. All hub-scoped state resets cleanly on disconnect, reconnect, or hub switch while
//! keeping [`FlowReqId`] strictly monotonic.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::{Value, json};

use crate::protocol::{FLOW_REMOVE_REQUEST_SCHEMA, FLOW_UPSERT_REQUEST_SCHEMA};
use crate::state::{FlowSummary, LastRun, RemovedFlow, merge_last_run};

const UPSERT_REFUSED: &str = "The hub didn't save that change. The routine is as it was.";
const CREATE_REFUSED: &str = "The hub didn't accept the new routine, so it wasn't added.";
const RENAME_REFUSED: &str = "The hub didn't save the new name. The routine is as it was.";
const REMOVE_REFUSED: &str = "The hub didn't remove that routine, so it's back in the list.";
pub(crate) const ID_BUSY: &str =
    "Another change for that routine is still saving. Try again in a moment.";

/// Client-minted identifier correlating one tracked routine management request with its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowReqId(u64);

/// One optimistic, non-destructive routine mutation submitted to [`FlowOps`].
///
/// Deletion is intentionally absent here so callers can only remove a routine through
/// [`RoutineUiEvent::ConfirmDelete`] after arming [`RoutineUiEvent::ArmDelete`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowEdit {
    Create {
        id: String,
        spec: Value,
        target: Box<FlowSummary>,
    },
    Toggle {
        id: String,
        enabled: bool,
        spec: Value,
        previous: Box<FlowSummary>,
        target: Box<FlowSummary>,
    },
    Update {
        id: String,
        spec: Value,
        previous: Box<FlowSummary>,
        target: Box<FlowSummary>,
    },
    Rename {
        old_id: String,
        new_id: String,
        spec: Value,
        old_row: Box<RemovedFlow>,
        target: Box<FlowSummary>,
    },
}

/// Module-private queued mutation; `Delete` is minted solely by `RoutineUiEvent::ConfirmDelete`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingEdit {
    Edit(FlowEdit),
    Delete {
        id: String,
        removed: Box<RemovedFlow>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActiveFlowOp {
    Creating {
        req_id: FlowReqId,
        candidate: Box<FlowSummary>,
    },
    Upserting {
        req_id: FlowReqId,
        id: String,
        confirmed: Box<FlowSummary>,
        candidate: Box<FlowSummary>,
    },
    RenamingUpsert {
        req_id: FlowReqId,
        old_id: String,
        old_row: Box<RemovedFlow>,
        candidate: Box<FlowSummary>,
    },
    RenamingRetire {
        req_id: FlowReqId,
        old_id: String,
        old_row: Box<RemovedFlow>,
        confirmed: Box<FlowSummary>,
    },
    Deleting {
        req_id: FlowReqId,
        removed: Box<RemovedFlow>,
    },
}

impl ActiveFlowOp {
    fn req_id(&self) -> FlowReqId {
        match self {
            Self::Creating { req_id, .. }
            | Self::Upserting { req_id, .. }
            | Self::RenamingUpsert { req_id, .. }
            | Self::RenamingRetire { req_id, .. }
            | Self::Deleting { req_id, .. } => *req_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowLane {
    active: ActiveFlowOp,
    waiting: VecDeque<PendingEdit>,
}

impl FlowLane {
    fn for_each_reserved_id<'a>(&'a self, lane_key: &'a str, mut visit: impl FnMut(&'a str)) {
        visit(lane_key);
        match &self.active {
            ActiveFlowOp::Creating { candidate, .. } => visit(candidate.id.as_str()),
            ActiveFlowOp::Upserting { id, .. } => visit(id.as_str()),
            ActiveFlowOp::RenamingUpsert {
                old_id, candidate, ..
            } => {
                visit(old_id.as_str());
                visit(candidate.id.as_str());
            }
            ActiveFlowOp::RenamingRetire {
                old_id, confirmed, ..
            } => {
                visit(old_id.as_str());
                visit(confirmed.id.as_str());
            }
            ActiveFlowOp::Deleting { removed, .. } => visit(removed.summary.id.as_str()),
        }
        for edit in &self.waiting {
            match edit {
                PendingEdit::Edit(
                    FlowEdit::Create { id, .. }
                    | FlowEdit::Toggle { id, .. }
                    | FlowEdit::Update { id, .. },
                )
                | PendingEdit::Delete { id, .. } => visit(id.as_str()),
                PendingEdit::Edit(FlowEdit::Rename { old_id, new_id, .. }) => {
                    visit(old_id.as_str());
                    visit(new_id.as_str());
                }
            }
        }
    }

    fn observe_run(&mut self, flow_id: &str, run: &LastRun) {
        match &mut self.active {
            ActiveFlowOp::Creating { candidate, .. } => {
                if candidate.id == flow_id {
                    apply_observed_run(&mut candidate.last_run, run);
                }
            }
            ActiveFlowOp::Upserting {
                id,
                confirmed,
                candidate,
                ..
            } => {
                if id.as_str() == flow_id {
                    apply_observed_run(&mut confirmed.last_run, run);
                    apply_observed_run(&mut candidate.last_run, run);
                }
            }
            ActiveFlowOp::RenamingUpsert {
                old_id,
                old_row,
                candidate,
                ..
            } => {
                if old_id.as_str() == flow_id {
                    apply_observed_run(&mut old_row.summary.last_run, run);
                }
                if candidate.id == flow_id {
                    apply_observed_run(&mut candidate.last_run, run);
                }
            }
            ActiveFlowOp::RenamingRetire {
                old_id,
                old_row,
                confirmed,
                ..
            } => {
                if old_id.as_str() == flow_id {
                    apply_observed_run(&mut old_row.summary.last_run, run);
                }
                if confirmed.id == flow_id {
                    apply_observed_run(&mut confirmed.last_run, run);
                }
            }
            ActiveFlowOp::Deleting { removed, .. } => {
                if removed.summary.id == flow_id {
                    apply_observed_run(&mut removed.summary.last_run, run);
                }
            }
        }
        for edit in &mut self.waiting {
            match edit {
                PendingEdit::Edit(FlowEdit::Create { id, target, .. }) => {
                    if id.as_str() == flow_id {
                        apply_observed_run(&mut target.last_run, run);
                    }
                }
                PendingEdit::Edit(
                    FlowEdit::Toggle {
                        id,
                        previous,
                        target,
                        ..
                    }
                    | FlowEdit::Update {
                        id,
                        previous,
                        target,
                        ..
                    },
                ) => {
                    if id.as_str() == flow_id {
                        apply_observed_run(&mut previous.last_run, run);
                        apply_observed_run(&mut target.last_run, run);
                    }
                }
                PendingEdit::Edit(FlowEdit::Rename {
                    old_id,
                    new_id,
                    old_row,
                    target,
                    ..
                }) => {
                    if old_id.as_str() == flow_id {
                        apply_observed_run(&mut old_row.summary.last_run, run);
                    }
                    if new_id.as_str() == flow_id {
                        apply_observed_run(&mut target.last_run, run);
                    }
                }
                PendingEdit::Delete { id, removed } => {
                    if id.as_str() == flow_id {
                        apply_observed_run(&mut removed.summary.last_run, run);
                    }
                }
            }
        }
    }
}

enum OpFailure {
    Refused,
    Transport(String),
}

impl OpFailure {
    fn format(self, said: &str) -> String {
        match self {
            Self::Refused => said.to_owned(),
            Self::Transport(message) => format!("{} {said}", message.trim_end()),
        }
    }
}

enum OpOutcome {
    Ok,
    Failed(OpFailure),
}

/// Sealed owner of in-flight and queued routine mutations, keyed by current logical flow id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowOps {
    next_id: u64,
    lanes: BTreeMap<String, FlowLane>,
}

/// Inputs accepted by [`FlowOps::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowOpEvent {
    Submit(FlowEdit),
    Answered {
        req_id: FlowReqId,
        ok: bool,
        error: Option<String>,
    },
    TransportFailed {
        req_id: FlowReqId,
        message: String,
    },
    ListLoaded {
        flows: Vec<FlowSummary>,
    },
    SessionReset,
}

/// Pure effects emitted by [`FlowOps::step`] for the `State` shell to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowOpEffect {
    Send {
        req_id: FlowReqId,
        schema: &'static str,
        payload: Value,
    },
    RemoveRow {
        id: String,
    },
    RestoreRow {
        id: String,
        summary: Box<FlowSummary>,
    },
    ReinsertRow {
        removed: Box<RemovedFlow>,
    },
    ReplaceRow {
        id: String,
        with: Box<RemovedFlow>,
    },
    SetRows {
        flows: Vec<FlowSummary>,
    },
    SetStatus(String),
}

fn saved_status(summary: &FlowSummary) -> String {
    if summary.active {
        format!("{} is saved on your hub.", summary.name)
    } else {
        format!("{} is saved and off.", summary.name)
    }
}

fn apply_observed_run(slot: &mut Option<LastRun>, run: &LastRun) {
    *slot = merge_last_run(Some(run.clone()), slot.take());
}

fn overlay_summary(existing: &mut FlowSummary, target: &FlowSummary) {
    let last_run = merge_last_run(target.last_run.clone(), existing.last_run.take());
    *existing = target.clone();
    existing.last_run = last_run;
}

fn overlay_upsert(flows: &mut Vec<FlowSummary>, target: &FlowSummary) {
    if let Some(pos) = flows.iter().position(|f| f.id == target.id) {
        overlay_summary(&mut flows[pos], target);
    } else {
        flows.push(target.clone());
    }
}

fn overlay_rename(
    flows: &mut Vec<FlowSummary>,
    old_id: &str,
    fallback_index: usize,
    target: &FlowSummary,
) {
    if let Some(old_pos) = flows.iter().position(|f| f.id == old_id) {
        if let Some(new_pos) = flows.iter().position(|f| f.id == target.id) {
            overlay_summary(&mut flows[new_pos], target);
            flows.retain(|f| f.id != old_id);
        } else {
            overlay_summary(&mut flows[old_pos], target);
        }
    } else if let Some(new_pos) = flows.iter().position(|f| f.id == target.id) {
        overlay_summary(&mut flows[new_pos], target);
    } else {
        let index = fallback_index.min(flows.len());
        flows.insert(index, target.clone());
    }
}

impl FlowOps {
    /// Returns `true` when `id` is reserved by an active or queued mutation, including the
    /// retiring old id of an unsettled rename.
    pub fn is_busy(&self, id: &str) -> bool {
        let mut found = false;
        for (key, lane) in &self.lanes {
            lane.for_each_reserved_id(key, |reserved| {
                if reserved == id {
                    found = true;
                }
            });
            if found {
                return true;
            }
        }
        false
    }

    /// Returns every flow id currently reserved by an active or queued mutation, including the
    /// retiring old id of an unsettled rename.
    pub fn reserved_ids(&self) -> BTreeSet<&str> {
        let mut ids = BTreeSet::new();
        for (key, lane) in &self.lanes {
            lane.for_each_reserved_id(key, |reserved| {
                ids.insert(reserved);
            });
        }
        ids
    }

    /// Returns `true` when no routine has an active or queued mutation.
    pub fn is_empty(&self) -> bool {
        self.lanes.is_empty()
    }

    /// Number of routines with an active mutation lane.
    pub fn len(&self) -> usize {
        self.lanes.len()
    }

    /// Returns `true` when `req_id` is the active in-flight request of some lane.
    pub fn has_request(&self, req_id: FlowReqId) -> bool {
        self.lanes.values().any(|lane| lane.active.req_id() == req_id)
    }

    fn mint_id(&mut self) -> FlowReqId {
        self.next_id = self.next_id.wrapping_add(1);
        FlowReqId(self.next_id)
    }

    /// Pure, exhaustive transition for routine mutation state.
    pub fn step(&mut self, event: FlowOpEvent) -> Vec<FlowOpEffect> {
        match event {
            FlowOpEvent::Submit(edit) => self.submit(PendingEdit::Edit(edit)),
            FlowOpEvent::Answered { req_id, ok, error: _ } => {
                let outcome = if ok {
                    OpOutcome::Ok
                } else {
                    OpOutcome::Failed(OpFailure::Refused)
                };
                self.settle(req_id, outcome)
            }
            FlowOpEvent::TransportFailed { req_id, message } => {
                self.settle(req_id, OpOutcome::Failed(OpFailure::Transport(message)))
            }
            FlowOpEvent::ListLoaded { flows } => {
                vec![FlowOpEffect::SetRows {
                    flows: self.reconcile_list(flows),
                }]
            }
            FlowOpEvent::SessionReset => {
                self.lanes.clear();
                Vec::new()
            }
        }
    }

    fn observe_run(&mut self, flow_id: &str, run: &LastRun) {
        for lane in self.lanes.values_mut() {
            lane.observe_run(flow_id, run);
        }
    }

    /// Re-applies all active and queued mutations over an incoming hub list response while
    /// preserving each active lane's confirmed rollback base against stale or overlapping
    /// snapshots and merging newer run facts.
    fn reconcile_list(&mut self, mut flows: Vec<FlowSummary>) -> Vec<FlowSummary> {
        for lane in self.lanes.values_mut() {
            match &mut lane.active {
                ActiveFlowOp::Creating { candidate, .. } => {
                    if let Some(pos) = flows.iter().position(|f| f.id == candidate.id) {
                        overlay_summary(&mut flows[pos], candidate);
                        candidate.last_run = flows[pos].last_run.clone();
                    } else {
                        flows.push((**candidate).clone());
                    }
                }
                ActiveFlowOp::Upserting {
                    id,
                    confirmed,
                    candidate,
                    ..
                } => {
                    if let Some(pos) = flows.iter().position(|f| f.id == *id) {
                        let list_run = flows[pos].last_run.clone();
                        confirmed.last_run = merge_last_run(confirmed.last_run.take(), list_run);
                        overlay_summary(&mut flows[pos], candidate);
                        candidate.last_run = flows[pos].last_run.clone();
                    } else {
                        flows.push((**candidate).clone());
                    }
                }
                ActiveFlowOp::RenamingUpsert {
                    old_id,
                    old_row,
                    candidate,
                    ..
                } => {
                    if let Some(old_pos) = flows.iter().position(|f| f.id == *old_id) {
                        old_row.index = old_pos;
                        old_row.summary.last_run = merge_last_run(
                            old_row.summary.last_run.take(),
                            flows[old_pos].last_run.clone(),
                        );
                    }
                    overlay_rename(&mut flows, old_id, old_row.index, candidate);
                    if let Some(row) = flows.iter().find(|f| f.id == candidate.id) {
                        candidate.last_run = row.last_run.clone();
                    }
                }
                ActiveFlowOp::RenamingRetire {
                    old_id,
                    old_row,
                    confirmed,
                    ..
                } => {
                    if let Some(old_pos) = flows.iter().position(|f| f.id == *old_id) {
                        old_row.index = old_pos;
                        let stale_old = flows.remove(old_pos);
                        old_row.summary.last_run =
                            merge_last_run(old_row.summary.last_run.take(), stale_old.last_run);
                    }
                    if let Some(new_pos) = flows.iter().position(|f| f.id == confirmed.id) {
                        overlay_summary(&mut flows[new_pos], confirmed);
                        confirmed.last_run = flows[new_pos].last_run.clone();
                    } else {
                        let index = old_row.index.min(flows.len());
                        flows.insert(index, (**confirmed).clone());
                    }
                }
                ActiveFlowOp::Deleting { removed, .. } => {
                    if let Some(pos) = flows.iter().position(|f| f.id == removed.summary.id) {
                        removed.index = pos;
                        let stale = flows.remove(pos);
                        removed.summary.last_run =
                            merge_last_run(removed.summary.last_run.take(), stale.last_run);
                    }
                }
            }
            for edit in &lane.waiting {
                match edit {
                    PendingEdit::Edit(
                        FlowEdit::Create { target, .. }
                        | FlowEdit::Toggle { target, .. }
                        | FlowEdit::Update { target, .. },
                    ) => overlay_upsert(&mut flows, target),
                    PendingEdit::Edit(FlowEdit::Rename {
                        old_id,
                        old_row,
                        target,
                        ..
                    }) => overlay_rename(&mut flows, old_id, old_row.index, target),
                    PendingEdit::Delete { id, .. } => {
                        flows.retain(|f| f.id != *id);
                    }
                }
            }
        }
        flows
    }

    fn submit(&mut self, edit: PendingEdit) -> Vec<FlowOpEffect> {
        match &edit {
            PendingEdit::Edit(FlowEdit::Create { id, .. }) => {
                if self.is_busy(id) {
                    return vec![FlowOpEffect::SetStatus(ID_BUSY.to_owned())];
                }
                let store_key = id.clone();
                let (active, send) = self.start_edit(edit, None);
                self.lanes.insert(
                    store_key,
                    FlowLane {
                        active,
                        waiting: VecDeque::new(),
                    },
                );
                vec![send]
            }
            PendingEdit::Edit(FlowEdit::Toggle { id, .. } | FlowEdit::Update { id, .. })
            | PendingEdit::Delete { id, .. } => {
                let key = id.clone();
                if let Some(lane) = self.lanes.get_mut(&key) {
                    lane.waiting.push_back(edit);
                    return Vec::new();
                }
                if self.is_busy(&key) {
                    return vec![FlowOpEffect::SetStatus(ID_BUSY.to_owned())];
                }
                let (active, send) = self.start_edit(edit, None);
                self.lanes.insert(
                    key,
                    FlowLane {
                        active,
                        waiting: VecDeque::new(),
                    },
                );
                vec![send]
            }
            PendingEdit::Edit(FlowEdit::Rename { old_id, new_id, .. }) => {
                if old_id == new_id || self.is_busy(new_id) {
                    return vec![FlowOpEffect::SetStatus(ID_BUSY.to_owned())];
                }
                let lookup_key = old_id.clone();
                let store_key = new_id.clone();
                if let Some(mut lane) = self.lanes.remove(&lookup_key) {
                    lane.waiting.push_back(edit);
                    self.lanes.insert(store_key, lane);
                    return Vec::new();
                }
                if self.is_busy(&lookup_key) {
                    return vec![FlowOpEffect::SetStatus(ID_BUSY.to_owned())];
                }
                let (active, send) = self.start_edit(edit, None);
                self.lanes.insert(
                    store_key,
                    FlowLane {
                        active,
                        waiting: VecDeque::new(),
                    },
                );
                vec![send]
            }
        }
    }

    fn start_edit(
        &mut self,
        edit: PendingEdit,
        confirmed_override: Option<Box<FlowSummary>>,
    ) -> (ActiveFlowOp, FlowOpEffect) {
        let req_id = self.mint_id();
        match edit {
            PendingEdit::Edit(FlowEdit::Create { id: _, spec, target }) => (
                ActiveFlowOp::Creating {
                    req_id,
                    candidate: target,
                },
                FlowOpEffect::Send {
                    req_id,
                    schema: FLOW_UPSERT_REQUEST_SCHEMA,
                    payload: json!({ "spec": spec }),
                },
            ),
            PendingEdit::Edit(
                FlowEdit::Toggle {
                    id,
                    enabled: _,
                    spec,
                    previous,
                    mut target,
                }
                | FlowEdit::Update {
                    id,
                    spec,
                    previous,
                    mut target,
                },
            ) => {
                let confirmed = confirmed_override.unwrap_or(previous);
                target.last_run =
                    merge_last_run(confirmed.last_run.clone(), target.last_run.take());
                (
                    ActiveFlowOp::Upserting {
                        req_id,
                        id,
                        confirmed,
                        candidate: target,
                    },
                    FlowOpEffect::Send {
                        req_id,
                        schema: FLOW_UPSERT_REQUEST_SCHEMA,
                        payload: json!({ "spec": spec }),
                    },
                )
            }
            PendingEdit::Edit(FlowEdit::Rename {
                old_id,
                new_id: _,
                spec,
                mut old_row,
                target,
            }) => {
                if let Some(confirmed) = confirmed_override {
                    old_row.summary = *confirmed;
                }
                (
                    ActiveFlowOp::RenamingUpsert {
                        req_id,
                        old_id,
                        old_row,
                        candidate: target,
                    },
                    FlowOpEffect::Send {
                        req_id,
                        schema: FLOW_UPSERT_REQUEST_SCHEMA,
                        payload: json!({ "spec": spec }),
                    },
                )
            }
            PendingEdit::Delete { id, mut removed } => {
                if let Some(confirmed) = confirmed_override {
                    removed.summary = *confirmed;
                }
                (
                    ActiveFlowOp::Deleting { req_id, removed },
                    FlowOpEffect::Send {
                        req_id,
                        schema: FLOW_REMOVE_REQUEST_SCHEMA,
                        payload: json!({ "id": id }),
                    },
                )
            }
        }
    }

    fn drain_next(
        &mut self,
        lane_key: String,
        mut waiting: VecDeque<PendingEdit>,
        confirmed: Box<FlowSummary>,
    ) -> Option<FlowOpEffect> {
        let next = waiting.pop_front()?;
        let (active, send) = self.start_edit(next, Some(confirmed));
        self.lanes.insert(lane_key, FlowLane { active, waiting });
        Some(send)
    }

    fn settle(&mut self, req_id: FlowReqId, outcome: OpOutcome) -> Vec<FlowOpEffect> {
        let Some(lane_key) = self
            .lanes
            .iter()
            .find(|(_, lane)| lane.active.req_id() == req_id)
            .map(|(key, _)| key.clone())
        else {
            return Vec::new();
        };
        let Some(FlowLane { active, waiting }) = self.lanes.remove(&lane_key) else {
            return Vec::new();
        };

        match (active, outcome) {
            (
                ActiveFlowOp::Creating { candidate, .. }
                | ActiveFlowOp::Upserting { candidate, .. },
                OpOutcome::Ok,
            ) => {
                if waiting.is_empty() {
                    vec![FlowOpEffect::SetStatus(saved_status(&candidate))]
                } else {
                    self.drain_next(lane_key, waiting, candidate).into_iter().collect()
                }
            }
            (ActiveFlowOp::Creating { .. }, OpOutcome::Failed(failure)) => vec![
                FlowOpEffect::RemoveRow { id: lane_key },
                FlowOpEffect::SetStatus(failure.format(CREATE_REFUSED)),
            ],
            (ActiveFlowOp::Upserting { id, confirmed, .. }, OpOutcome::Failed(failure)) => {
                if waiting.is_empty() {
                    vec![
                        FlowOpEffect::RestoreRow {
                            id,
                            summary: confirmed,
                        },
                        FlowOpEffect::SetStatus(failure.format(UPSERT_REFUSED)),
                    ]
                } else {
                    self.drain_next(lane_key, waiting, confirmed).into_iter().collect()
                }
            }
            (
                ActiveFlowOp::RenamingUpsert {
                    old_id,
                    old_row,
                    candidate,
                    ..
                },
                OpOutcome::Ok,
            ) => {
                let retire_id = self.mint_id();
                let status = saved_status(&candidate);
                self.lanes.insert(
                    lane_key,
                    FlowLane {
                        active: ActiveFlowOp::RenamingRetire {
                            req_id: retire_id,
                            old_id: old_id.clone(),
                            old_row,
                            confirmed: candidate,
                        },
                        waiting,
                    },
                );
                vec![
                    FlowOpEffect::SetStatus(status),
                    FlowOpEffect::Send {
                        req_id: retire_id,
                        schema: FLOW_REMOVE_REQUEST_SCHEMA,
                        payload: json!({ "id": old_id }),
                    },
                ]
            }
            (ActiveFlowOp::RenamingUpsert { old_row, .. }, OpOutcome::Failed(failure)) => vec![
                FlowOpEffect::ReplaceRow {
                    id: lane_key,
                    with: old_row,
                },
                FlowOpEffect::SetStatus(failure.format(RENAME_REFUSED)),
            ],
            (ActiveFlowOp::RenamingRetire { confirmed, .. }, OpOutcome::Ok) => {
                // Retiring a renamed routine's old id is part of the rename, not a delete.
                self.drain_next(lane_key, waiting, confirmed).into_iter().collect()
            }
            (
                ActiveFlowOp::RenamingRetire {
                    old_row,
                    confirmed,
                    ..
                },
                OpOutcome::Failed(failure),
            ) => {
                let kept_both = format!(
                    "{} is saved, but the hub kept the routine under its old name too. Delete the one you don't want.",
                    confirmed.name
                );
                let mut effects = vec![
                    FlowOpEffect::ReinsertRow { removed: old_row },
                    FlowOpEffect::SetStatus(failure.format(&kept_both)),
                ];
                if let Some(send) = self.drain_next(lane_key, waiting, confirmed) {
                    effects.push(send);
                }
                effects
            }
            (ActiveFlowOp::Deleting { .. }, OpOutcome::Ok) => {
                vec![FlowOpEffect::SetStatus("Routine deleted.".to_owned())]
            }
            (ActiveFlowOp::Deleting { removed, .. }, OpOutcome::Failed(failure)) => vec![
                FlowOpEffect::ReinsertRow { removed },
                FlowOpEffect::SetStatus(failure.format(REMOVE_REFUSED)),
            ],
        }
    }
}

/// Whether a manual Run now asks the hub to check the routine's conditions first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunCheck {
    Always,
    IfConditions,
}

impl RunCheck {
    pub fn checks_conditions(self) -> bool {
        self == Self::IfConditions
    }
}

/// The last Run now feedback shown under a routine row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunNotice {
    pub flow_id: String,
    pub message: String,
    in_progress: bool,
}

/// Two-step delete confirmation bound to the exact routine id being edited.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DeleteConfirm {
    #[default]
    Idle,
    Armed {
        flow_id: String,
    },
}

/// Sealed routine screen state that is not the draft itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutineUi {
    delete: DeleteConfirm,
    /// Option lists showing every entry instead of the first few.
    expanded: BTreeSet<String>,
    /// At most one in-flight manual run per flow id, keyed by flow id.
    running: BTreeMap<String, (FlowReqId, RunCheck)>,
    /// The last Run now: which routine, and what happened.
    last_run: Option<RunNotice>,
    /// Owns create, upsert, rename (upsert then retire), and delete mutations.
    ops: FlowOps,
}

/// Inputs accepted by [`RoutineUi::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutineUiEvent {
    ArmDelete {
        flow_id: String,
    },
    DisarmDelete,
    ConfirmDelete {
        flow_id: String,
        removed: Box<RemovedFlow>,
    },
    StartRun {
        flow_id: String,
        check: RunCheck,
    },
    RunAnswered {
        req_id: FlowReqId,
        flow_id: String,
        notice: Option<String>,
    },
    RunFailed {
        req_id: FlowReqId,
        message: String,
    },
    SetRunNotice {
        flow_id: String,
        message: String,
    },
    RunFactObserved {
        flow_id: String,
        run: LastRun,
    },
    FlowOp(FlowOpEvent),
    ToggleExpanded {
        key: String,
    },
    CollapseExpanded {
        key: String,
    },
    ClearExpanded,
    /// Same-hub epoch bump (transient disconnect or reconnect): drops in-flight ops and runs,
    /// keeps `expanded` and settled `last_run` notices.
    CancelInFlight,
    /// Sign-out, hub switch, or fresh snapshot: resets all hub-scoped state.
    ClearHub,
}

/// Pure effects emitted by [`RoutineUi::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutineUiEffect {
    Flow(FlowOpEffect),
    SendRun {
        req_id: FlowReqId,
        flow_id: String,
        check: RunCheck,
    },
    DeleteNotArmed,
}

impl RoutineUi {
    /// Returns `true` when Delete is armed for this exact `flow_id`.
    pub fn is_delete_armed(&self, flow_id: &str) -> bool {
        match &self.delete {
            DeleteConfirm::Idle => false,
            DeleteConfirm::Armed { flow_id: armed } => armed == flow_id,
        }
    }

    /// Returns `true` when a manual Run now is currently awaiting a reply for `flow_id`.
    pub fn is_running(&self, flow_id: &str) -> bool {
        self.running.contains_key(flow_id)
    }

    /// Returns the flow id whose active manual Run now carries `req_id`, if any.
    pub fn running_flow(&self, req_id: FlowReqId) -> Option<&str> {
        self.running
            .iter()
            .find(|(_, (active, _))| *active == req_id)
            .map(|(flow_id, _)| flow_id.as_str())
    }

    /// Returns the last Run now notice, if any.
    pub fn last_run(&self) -> Option<&RunNotice> {
        self.last_run.as_ref()
    }

    /// Returns `true` when the option list named `key` is expanded.
    pub fn is_expanded(&self, key: &str) -> bool {
        self.expanded.contains(key)
    }

    /// Read-only view of in-flight and queued routine mutations.
    pub fn ops(&self) -> &FlowOps {
        &self.ops
    }

    /// Drops in-flight routine mutations, manual runs, and armed delete on a session epoch bump.
    pub fn cancel_in_flight(&mut self) {
        let _ = self.step(RoutineUiEvent::CancelInFlight);
    }

    /// Resets all hub-scoped routine UI state while preserving monotonic request ids.
    pub fn clear_hub_state(&mut self) {
        let _ = self.step(RoutineUiEvent::ClearHub);
    }

    /// Pure, exhaustive transition for routine screen state.
    pub fn step(&mut self, event: RoutineUiEvent) -> Vec<RoutineUiEffect> {
        match event {
            RoutineUiEvent::ArmDelete { flow_id } => {
                self.delete = DeleteConfirm::Armed { flow_id };
                Vec::new()
            }
            RoutineUiEvent::DisarmDelete => {
                self.delete = DeleteConfirm::Idle;
                Vec::new()
            }
            RoutineUiEvent::ConfirmDelete { flow_id, removed } => match &self.delete {
                DeleteConfirm::Armed { flow_id: armed } if *armed == flow_id => {
                    self.delete = DeleteConfirm::Idle;
                    self.ops
                        .submit(PendingEdit::Delete {
                            id: flow_id,
                            removed,
                        })
                        .into_iter()
                        .map(RoutineUiEffect::Flow)
                        .collect()
                }
                DeleteConfirm::Armed { .. } | DeleteConfirm::Idle => {
                    vec![RoutineUiEffect::DeleteNotArmed]
                }
            },
            RoutineUiEvent::StartRun { flow_id, check } => {
                let req_id = self.ops.mint_id();
                let message = match check {
                    RunCheck::Always => "Starting…",
                    RunCheck::IfConditions => "Checking its conditions…",
                };
                self.running.insert(flow_id.clone(), (req_id, check));
                self.last_run = Some(RunNotice {
                    flow_id: flow_id.clone(),
                    message: message.to_owned(),
                    in_progress: true,
                });
                vec![RoutineUiEffect::SendRun {
                    req_id,
                    flow_id,
                    check,
                }]
            }
            RoutineUiEvent::RunAnswered {
                req_id,
                flow_id,
                notice,
            } => {
                let matches = self
                    .running
                    .get(&flow_id)
                    .is_some_and(|(active, _)| *active == req_id);
                if matches {
                    self.running.remove(&flow_id);
                    match notice {
                        Some(message) => {
                            self.last_run = Some(RunNotice {
                                flow_id,
                                message,
                                in_progress: false,
                            });
                        }
                        None => {
                            if self.last_run.as_ref().is_some_and(|n| n.flow_id == flow_id) {
                                self.last_run = None;
                            }
                        }
                    }
                }
                Vec::new()
            }
            RoutineUiEvent::RunFailed { req_id, message } => {
                if let Some(flow_id) = self.running_flow(req_id).map(str::to_owned) {
                    self.running.remove(&flow_id);
                    self.last_run = Some(RunNotice {
                        flow_id,
                        message,
                        in_progress: false,
                    });
                }
                Vec::new()
            }
            RoutineUiEvent::SetRunNotice { flow_id, message } => {
                self.last_run = Some(RunNotice {
                    flow_id,
                    message,
                    in_progress: false,
                });
                Vec::new()
            }
            RoutineUiEvent::RunFactObserved { flow_id, run } => {
                if self.last_run.as_ref().is_some_and(|n| n.flow_id == flow_id) {
                    self.last_run = None;
                }
                self.ops.observe_run(&flow_id, &run);
                Vec::new()
            }
            RoutineUiEvent::FlowOp(flow_event) => self
                .ops
                .step(flow_event)
                .into_iter()
                .map(RoutineUiEffect::Flow)
                .collect(),
            RoutineUiEvent::ToggleExpanded { key } => {
                if !self.expanded.remove(&key) {
                    self.expanded.insert(key);
                }
                Vec::new()
            }
            RoutineUiEvent::CollapseExpanded { key } => {
                self.expanded.remove(&key);
                Vec::new()
            }
            RoutineUiEvent::ClearExpanded => {
                self.expanded.clear();
                Vec::new()
            }
            RoutineUiEvent::CancelInFlight => {
                self.delete = DeleteConfirm::Idle;
                self.running.clear();
                if self.last_run.as_ref().is_some_and(|n| n.in_progress) {
                    self.last_run = None;
                }
                let _ = self.ops.step(FlowOpEvent::SessionReset);
                Vec::new()
            }
            RoutineUiEvent::ClearHub => {
                self.delete = DeleteConfirm::Idle;
                self.expanded.clear();
                self.running.clear();
                self.last_run = None;
                let _ = self.ops.step(FlowOpEvent::SessionReset);
                Vec::new()
            }
        }
    }
}
