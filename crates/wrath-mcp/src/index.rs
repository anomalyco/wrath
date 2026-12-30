//! The SSE pump publishes immutable scoped snapshots. An invalidation replaces
//! the generation token immediately; an earlier fetch cannot satisfy later reads.
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, watch};
use wrath_client::{error::TransportCause, ClientError, WrathClient};
use wrath_protocol::{
    readings, CommandPolicy, Device, DeviceHealth, DevicePolicy, DevicesResponse, Event, GrantAskPayload,
};
use uuid::Uuid;

pub(crate) const MAX_DEVICES: usize = 4096;

const LIVENESS: [&str; 4] = ["liveness", "last_seen", "evaluated_at", "missed_intervals"];

#[derive(Clone, Copy, PartialEq)]
struct Bounds {
    min: Option<f64>,
    max: Option<f64>,
}

impl Bounds {
    fn from_payload(payload: &Value) -> Option<Self> {
        let min = payload.get("min").and_then(Value::as_f64);
        let max = payload.get("max").and_then(Value::as_f64);
        (min.is_some() || max.is_some()).then_some(Self { min, max })
    }

    fn merge(self, next: Self) -> Self {
        Self {
            min: next.min.or(self.min),
            max: next.max.or(self.max),
        }
    }
}

#[derive(Default, Clone)]
pub(crate) struct Inventory {
    pub devices: Vec<Device>,
    pub integration_scenes: Vec<wrath_protocol::IntegrationScene>,
    policies: HashMap<Uuid, DevicePolicy>,
    by_path: HashMap<String, usize>,
    /// Last advertised bounds per device and schema family already covered by
    /// this snapshot (or by a fetch started after the invalidating report) for
    /// unseeded policies, which omit `readings`.
    observed_bounds: HashMap<Uuid, HashMap<String, Bounds>>,
}

impl Inventory {
    pub fn new(mut response: DevicesResponse) -> Result<Self, ClientError> {
        if response.devices.len() > MAX_DEVICES || response.policies.len() > MAX_DEVICES
            || response.integration_scenes.len() > MAX_DEVICES
        {
            // A truncated set could turn an ambiguous name into a unique match.
            return Err(ClientError::Decode("The device index is full.".into()));
        }
        response.devices.sort_by_key(|d| d.id);
        let by_path = response
            .devices
            .iter()
            .enumerate()
            .map(|(i, d)| (d.path.to_string(), i))
            .collect();
        Ok(Self {
            devices: response.devices,
            integration_scenes: response.integration_scenes,
            policies: response.policies.into_iter().map(|p| (p.id, p)).collect(),
            by_path,
            observed_bounds: HashMap::new(),
        })
    }

    pub fn get(&self, path: &str) -> Option<&Device> {
        self.by_path.get(path).map(|i| &self.devices[*i])
    }

    pub fn by_id(&self, id: Uuid) -> Option<&Device> {
        let i = self.devices.binary_search_by_key(&id, |d| d.id).ok()?;
        self.devices.get(i)
    }

    pub fn policy(&self, d: &Device) -> Option<&DevicePolicy> {
        self.policies.get(&d.id)
    }

    pub fn commands(&self, d: &Device) -> &[CommandPolicy] {
        self.policy(d).map_or(&[], |p| &p.commands)
    }

    /// The hub clock is relative to its own boot. Convert only durations.
    pub fn next_expiry(&self) -> Option<tokio::time::Instant> {
        // Read-only Things have no command plan. Use the same hub's
        // clock from another plan or ask again if no clock is visible.
        let now = self.policies.values()
            .flat_map(|p| &p.commands).map(|c| c.plan.now_ms).max();
        let overrides = self.policies.values().filter_map(|p| {
            let lease = p.active_override?;
            Some(now.map_or(1_000, |now| lease.expires_at_ms.saturating_sub(now)))
        });
        let ms = self
            .policies
            .values()
            .flat_map(|p| &p.commands)
            .filter_map(|c| {
                let plan = &c.plan;
                match plan.gate {
                    wrath_core::safety::ActionGate::Refuse {
                        refusal: wrath_core::safety::PolicyRefusal::RateLimited { retry_after_ms },
                    } => Some(retry_after_ms),
                    _ => plan
                        .active_override
                        .map(|lease| lease.expires_at_ms.saturating_sub(plan.now_ms)),
                }
            })
            .chain(overrides)
            .min()?;
        tokio::time::Instant::now().checked_add(std::time::Duration::from_millis(ms.max(1)))
    }

    pub fn schemas(&self, d: &Device) -> Vec<String> {
        self.commands(d)
            .iter()
            .map(|c| c.schema.to_string())
            .collect()
    }

    fn unseeded_bounds(&self, event: &Event) -> Option<Bounds> {
        let &slot = self.by_path.get(event.path.as_str())?;
        let device = &self.devices[slot];
        if device.id != event.thing_id.id {
            return None;
        }
        let policy = self.policies.get(&device.id)?;
        if policy.retained.is_some() || !has_matching_clamps(policy, event.schema.family()) {
            return None;
        }
        Bounds::from_payload(&event.payload)
    }

    /// Whether `event` requires fencing readers until a fresh directory fetch
    /// (unknown path, changed Thing identity, or changed numeric command bound).
    fn invalidates(&self, event: &Event) -> bool {
        let Some(&slot) = self.by_path.get(event.path.as_str()) else {
            return true;
        };
        let device = &self.devices[slot];
        if device.id != event.thing_id.id {
            return true;
        }
        let Some(policy) = self.policies.get(&device.id) else {
            return false;
        };
        let family = event.schema.family();
        let observed = self
            .observed_bounds
            .get(&device.id)
            .and_then(|bounds| bounds.get(family))
            .copied();
        bounds_changed(
            policy,
            family,
            policy.readings.get(family),
            observed,
            &event.payload,
        )
    }

    /// A single device report can change several attributes (or remove them).
    /// Rebuild that device from the same inputs as the directory, never by
    /// merging fields into yesterday's rendered attributes.
    fn report(&mut self, event: &Event) -> Applied {
        let Some(&slot) = self.by_path.get(event.path.as_str()) else {
            return Applied::Invalidate;
        };
        let device = &mut self.devices[slot];
        if device.id != event.thing_id.id {
            return Applied::Invalidate;
        }
        let device_id = device.id;
        let Some(policy) = self.policies.get_mut(&device_id) else {
            // No scoped seed. Never infer permissions from a report.
            return Applied::Ok;
        };
        let family = event.schema.family();
        let old = policy.readings.get(family);
        let observed = self
            .observed_bounds
            .get(&device_id)
            .and_then(|bounds| bounds.get(family))
            .copied();
        let changed = bounds_changed(policy, family, old, observed, &event.payload);
        let Some(retained) = policy.retained.as_ref() else {
            let bounds = Bounds::from_payload(&event.payload)
                .filter(|_| has_matching_clamps(policy, family));
            if let Some(bounds) = bounds {
                record_bounds(&mut self.observed_bounds, device_id, family, bounds);
            }
            if changed {
                return Applied::Invalidate;
            }
            // Unseeded listing: revalidate from the hub without projecting over
            // an empty readings map (which would wipe availability or state)
            // and without rejecting freshly fetched snapshots in a livelock.
            return Applied::Unseeded;
        };
        if changed {
            return Applied::Invalidate;
        }
        if !retained.contains(&event.schema) {
            return Applied::Ok;
        }
        let fields = readings::input(device.kind, family, &event.payload);
        // Even an empty retained payload counts as a reading. Replace the
        // entire family so missing fields fall back to lower-priority inputs.
        let value = fields.unwrap_or_else(|| Value::Object(Default::default()));
        if old == Some(&value) {
            return Applied::Ok;
        }
        policy.readings.insert(family.to_owned(), value);
        let mut next = readings::project(
            device.kind,
            Some(&policy.readings),
            device.not_answering_since_ms,
            wrath_routines::names::stateless_button(device.capabilities.iter().map(|s| s.as_str())),
        );
        for key in LIVENESS {
            if let Some(value) = device.state.remove(key) {
                next.state.insert(key.into(), value);
            }
        }
        device.state = next.state;
        device.summary = next.summary;
        device.available = next.available;
        Applied::Ok
    }

    fn record_health(&mut self, health: &DeviceHealth) {
        let Some(&i) = self.by_path.get(health.subject.path.as_str()) else {
            return;
        };
        if self.devices[i].id != health.subject.thing_id.id {
            return;
        }
        let fields = &mut self.devices[i].state;
        for key in LIVENESS {
            fields.remove(key);
        }
        fields.insert("liveness".into(), serde_json::json!(health.state));
        for (key, at) in [("last_seen", health.last_seen), ("evaluated_at", health.evaluated_at)] {
            if let Some(at) = at {
                fields.insert(key.into(), serde_json::json!(at));
            }
        }
        if let Some(n) = health.missed_intervals {
            fields.insert("missed_intervals".into(), n.into());
        }
    }
}

/// Borrow live events and own only the ones staged during a directory fetch.
/// Health transitions keep the decoded subject instead of the diagnostic event.
enum Report<T> {
    Device(T),
    Health(DeviceHealth),
}

enum Applied {
    Ok,
    /// Cannot project locally because the listing has no retained seed; schedule
    /// a non-blocking revalidation instead of fencing readers or dropping fetches.
    Unseeded,
    /// Identity or numeric command bound changed; fence readers until refetched.
    Invalidate,
}

fn matching_clamps<'a>(
    policy: &'a DevicePolicy,
    family: &'a str,
) -> impl Iterator<Item = &'a wrath_core::safety::ValueClamp> + 'a {
    policy
        .commands
        .iter()
        .filter(move |c| {
            let cmd = c.schema.family();
            cmd == family
                || cmd.strip_suffix(".request") == Some(family)
                || cmd.strip_suffix(".command.request") == Some(family)
        })
        .flat_map(|c| &c.plan.clamps)
}

fn has_matching_clamps(policy: &DevicePolicy, family: &str) -> bool {
    matching_clamps(policy, family).next().is_some()
}

fn reconcile_bounds(policy: &DevicePolicy, family: &str, bounds: Bounds) -> Option<Bounds> {
    if !has_matching_clamps(policy, family) {
        return None;
    }
    // The hub tightens effective clamps with `min.max(observed)` and
    // `max.min(observed)`, so an observation tighter than a fetched clamp is
    // stale and cannot suppress a subsequent tightening report.
    let min = bounds
        .min
        .filter(|&min| matching_clamps(policy, family).all(|c| min <= c.min));
    let max = bounds
        .max
        .filter(|&max| matching_clamps(policy, family).all(|c| max >= c.max));
    (min.is_some() || max.is_some()).then_some(Bounds { min, max })
}

fn record_bounds(
    observed: &mut HashMap<Uuid, HashMap<String, Bounds>>,
    id: Uuid,
    family: &str,
    bounds: Bounds,
) -> bool {
    let families = observed.entry(id).or_default();
    if let Some(entry) = families.get_mut(family) {
        let next = entry.merge(bounds);
        if *entry == next {
            return false;
        }
        *entry = next;
        true
    } else {
        families.insert(family.to_owned(), bounds);
        true
    }
}

fn bounds_changed(
    policy: &DevicePolicy,
    family: &str,
    old: Option<&Value>,
    observed: Option<Bounds>,
    payload: &Value,
) -> bool {
    // Sensor aggregates also have changing minima and maxima. Only a
    // device with numeric commands can have a stale command limit.
    if policy.commands.iter().all(|c| c.plan.clamps.is_empty()) {
        return false;
    }
    if policy.retained.is_some() {
        return ["min", "max"].iter().any(|key| {
            payload
                .get(key)
                .and_then(Value::as_f64)
                .is_some_and(|bound| {
                    old.and_then(|v| v.get(key)).and_then(Value::as_f64) != Some(bound)
                })
        });
    }
    let Some(reported) = Bounds::from_payload(payload) else {
        return false;
    };
    if !has_matching_clamps(policy, family) {
        return false;
    }
    let observed = observed.and_then(|bounds| reconcile_bounds(policy, family, bounds));
    let min_changed = reported.min.is_some_and(|bound| {
        let known = old
            .and_then(|v| v.get("min"))
            .and_then(Value::as_f64)
            .or_else(|| observed.and_then(|b| b.min));
        known != Some(bound) && matching_clamps(policy, family).any(|c| c.min != bound)
    });
    let max_changed = reported.max.is_some_and(|bound| {
        let known = old
            .and_then(|v| v.get("max"))
            .and_then(Value::as_f64)
            .or_else(|| observed.and_then(|b| b.max));
        known != Some(bound) && matching_clamps(policy, family).any(|c| c.max != bound)
    });
    min_changed || max_changed
}

impl<T: std::ops::Deref<Target = Event>> Report<T> {
    fn apply(&self, inventory: &mut Inventory) -> Applied {
        match self {
            Self::Device(event) => inventory.report(event),
            Self::Health(health) => {
                inventory.record_health(health);
                Applied::Ok
            }
        }
    }

    fn invalidates(&self, inventory: &Inventory) -> bool {
        match self {
            Self::Device(event) => inventory.invalidates(event),
            Self::Health(_) => false,
        }
    }
}

struct Staged {
    report: Report<Box<Event>>,
    bytes: usize,
}

/// Coalesce only the state overlay, not the event notifications. The pending
/// facts belong to this stream and cannot cross a gap or a reconnect.
#[derive(Default)]
pub(crate) struct Pending {
    latest: HashMap<(Uuid, String), Staged>,
    bytes: usize,
}

impl Pending {
    fn stage(&mut self, report: &Report<&Event>) -> bool {
        let (id, family, size) = match report {
            Report::Device(event) => (event.thing_id.id, event.schema.family(), event.payload.to_string().len()),
            Report::Health(health) => (
                health.subject.thing_id.id,
                "device.health",
                size_of::<DeviceHealth>() + health.subject.path.as_str().len(),
            ),
        };
        // Do not let a replacement erase the evidence that the path changed.
        // Bound the overlay by a single directory's wire budget as well as
        // by key count: an individual SSE frame can be large.
        let key = (id, family.to_owned());
        if let Some(old) = self.latest.remove(&key) {
            self.bytes -= old.bytes;
        }
        if self.latest.len() >= MAX_DEVICES
            || self.bytes + size > wrath_client::MAX_HTTP_RESPONSE_BYTES
        {
            *self = Self::default();
            return false;
        }
        self.bytes += size;
        let owned = match report {
            Report::Device(event) => Report::Device(Box::new((*event).clone())),
            Report::Health(health) => Report::Health(health.clone()),
        };
        self.latest.insert(key, Staged { report: owned, bytes: size });
        true
    }

    fn superseded(&mut self) {
        // Transition-only health has no retained equivalent. Carry it
        // through superseding fetches, but never across a gap.
        self.latest.retain(|_, staged| match staged.report {
            Report::Health(_) => true,
            Report::Device(_) => {
                self.bytes -= staged.bytes;
                false
            }
        });
    }
}

#[derive(Clone)]
pub(crate) enum State {
    Starting,
    Refreshing(Arc<Inventory>),
    /// A published snapshot awaiting a background refresh after an unseeded
    /// report. Readers see this snapshot instead of blocking behind continuous
    /// telemetry; identity, policy, or bound changes still upgrade to `Refreshing`.
    Revalidating(Arc<Inventory>),
    Connected(Arc<Inventory>),
    Unavailable(Option<TransportCause>),
    Revoked,
}

impl State {
    pub(crate) fn labels(&self) -> Arc<Inventory> {
        match self {
            Self::Connected(last) | Self::Refreshing(last) | Self::Revalidating(last) => {
                last.clone()
            }
            _ => Arc::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Invalidation {
    Disconnected(Option<TransportCause>),
    Revoked,
}

#[derive(Clone)]
pub(crate) struct McpIndex {
    state: watch::Sender<Arc<State>>,
    pub asks: broadcast::Sender<GrantAskPayload>,
}

impl Default for McpIndex {
    fn default() -> Self {
        Self {
            state: watch::channel(Arc::new(State::Starting)).0,
            asks: broadcast::channel(64).0,
        }
    }
}

impl McpIndex {
    pub fn invalidate(&self, reason: Invalidation) {
        self.state.send_if_modified(|state| {
            if matches!(**state, State::Revoked) {
                return false;
            }
            *state = Arc::new(match reason {
                Invalidation::Disconnected(cause) => State::Unavailable(cause),
                Invalidation::Revoked => State::Revoked,
            });
            true
        });
    }

    pub fn dirty(&self) {
        self.state.send_if_modified(|state| {
            if matches!(**state, State::Revoked | State::Unavailable(_)) {
                return false;
            }
            *state = Arc::new(State::Refreshing(state.labels()));
            true
        });
    }

    pub fn reseed(&self) {
        self.state.send_if_modified(|state| {
            if matches!(**state, State::Revoked) {
                return false;
            }
            *state = Arc::new(State::Refreshing(Arc::default()));
            true
        });
    }

    #[cfg(test)]
    pub(crate) fn refreshing(&self) -> bool {
        matches!(
            &**self.state.borrow(),
            State::Refreshing(_) | State::Revalidating(_)
        )
    }

    pub fn disconnect_cause(&self) -> Option<TransportCause> {
        match &**self.state.borrow() {
            State::Unavailable(cause) => *cause,
            _ => None,
        }
    }

    /// Resolves once the index is unavailable, so the pump can drop a stream
    /// that a failed direct hub call proved unreachable.
    pub async fn disconnected(&self) {
        let mut rx = self.state.subscribe();
        // The index owns the sender, so the watch never closes under it.
        let _ = rx.wait_for(|state| matches!(**state, State::Unavailable(_))).await;
    }

    pub fn revoked(&self) -> bool {
        matches!(&**self.state.borrow(), State::Revoked)
    }

    /// Only the pump uses the previous snapshot for notification labels.
    /// Tool readers wait for a fresh generation instead.
    pub fn labels(&self) -> Arc<Inventory> {
        self.state.borrow().labels()
    }

    /// The watch normally owns the sole reference. Copy only while a reader
    /// still holds the old snapshot. A fact must never reopen a dirty index.
    pub fn observe(&self, event: &Event, pending: &mut Pending) -> Option<DeviceHealth> {
        let report = match event.schema.as_str() {
            "device.health@1" => Report::Health(DeviceHealth::deserialize(&event.payload).ok()?),
            _ => Report::Device(event),
        };
        self.state.send_if_modified(|state| {
            // Do not copy a live fetch ticket: pointer identity fences the response.
            match state.as_ref() {
                State::Refreshing(_) => {
                    if pending.stage(&report) {
                        return false;
                    }
                    *state = Arc::new(State::Refreshing(Arc::default()));
                    return true;
                }
                State::Revalidating(current) => {
                    if report.invalidates(current) {
                        let mut last = current.clone();
                        if let Report::Device(event) = &report {
                            if let Some(bounds) = current.unseeded_bounds(event) {
                                record_bounds(
                                    &mut Arc::make_mut(&mut last).observed_bounds,
                                    event.thing_id.id,
                                    event.schema.family(),
                                    bounds,
                                );
                            }
                        }
                        *state = Arc::new(State::Refreshing(last));
                        return true;
                    }
                    if pending.stage(&report) {
                        return false;
                    }
                    *state = Arc::new(State::Refreshing(Arc::default()));
                    return true;
                }
                _ => {}
            }
            let State::Connected(current) = Arc::make_mut(state) else {
                return false;
            };
            match report.apply(Arc::make_mut(current)) {
                Applied::Ok => {}
                Applied::Unseeded => *state = Arc::new(State::Revalidating(current.clone())),
                Applied::Invalidate => *state = Arc::new(State::Refreshing(current.clone())),
            }
            true
        });
        match report {
            Report::Health(health) => Some(health),
            Report::Device(_) => None,
        }
    }

    /// Polled concurrently with the stream, with at most one HTTP call in
    /// flight. Dropping this future at disconnect also drops the HTTP request.
    pub async fn fetch(
        &self,
        client: &WrathClient,
    ) -> (Arc<State>, Result<Inventory, ClientError>) {
        let mut rx = self.state.subscribe();
        let ticket = rx
            .wait_for(|s| matches!(**s, State::Refreshing(_) | State::Revalidating(_)))
            .await
            .expect("index owns its sender")
            .clone();
        (
            ticket,
            client.device_policies().await.and_then(Inventory::new),
        )
    }

    pub fn publish(
        &self,
        ticket: &Arc<State>,
        mut inventory: Inventory,
        pending: &mut Pending,
    ) -> Option<Arc<Inventory>> {
        let last = ticket.labels();
        for device in &mut inventory.devices {
            if let Some(previous) = last.get(device.path.as_str()).filter(|d| d.id == device.id) {
                for key in LIVENESS {
                    if let Some(value) = previous.state.get(key) {
                        device.state.insert(key.into(), value.clone());
                    }
                }
            }
        }
        // A changed identity or bound must come from the hub. The next
        // GET starts after these reports, so it covers the consumed overlay.
        if !Arc::ptr_eq(&self.state.borrow(), ticket) {
            pending.superseded();
            return None;
        }
        for (id, families) in &last.observed_bounds {
            let Some(policy) = inventory.policies.get(id) else {
                continue;
            };
            if policy.retained.is_some() {
                continue;
            }
            for (family, &bounds) in families {
                if let Some(bounds) = reconcile_bounds(policy, family, bounds) {
                    record_bounds(&mut inventory.observed_bounds, *id, family, bounds);
                }
            }
        }
        let mut unseeded = false;
        for staged in pending.latest.values() {
            match staged.report.apply(&mut inventory) {
                Applied::Ok => {}
                Applied::Unseeded => unseeded = true,
                Applied::Invalidate => {
                    let mut next_labels = None;
                    let mut recorded = false;
                    for other in pending.latest.values() {
                        if let Report::Device(event) = &other.report {
                            if let Some(bounds) = inventory.unseeded_bounds(event) {
                                let labels = next_labels.get_or_insert_with(|| last.clone());
                                recorded |= record_bounds(
                                    &mut Arc::make_mut(labels).observed_bounds,
                                    event.thing_id.id,
                                    event.schema.family(),
                                    bounds,
                                );
                            }
                        }
                    }
                    pending.superseded();
                    self.state.send_if_modified(|current| {
                        if !Arc::ptr_eq(current, ticket) {
                            return false;
                        }
                        if matches!(**current, State::Revalidating(_)) || recorded {
                            let labels = next_labels
                                .filter(|_| recorded)
                                .unwrap_or_else(|| current.labels());
                            *current = Arc::new(State::Refreshing(labels));
                            return true;
                        }
                        false
                    });
                    return None;
                }
            }
        }
        let next = Arc::new(inventory);
        self.state
            .send_if_modified(|current| {
                // The fetch owns a strong reference, so address reuse cannot
                // turn a superseded ticket into the current generation.
                if !Arc::ptr_eq(current, ticket) {
                    return false;
                }
                *current = Arc::new(if unseeded {
                    State::Revalidating(next.clone())
                } else {
                    State::Connected(next.clone())
                });
                true
            })
            .then(|| {
                *pending = Pending::default();
                next
            })
    }

    pub async fn read(&self) -> Result<Arc<Inventory>, ClientError> {
        let mut rx = self.state.subscribe();
        let snapshot = rx
            .wait_for(|state| !matches!(**state, State::Starting | State::Refreshing(_)))
            .await
            .map_err(|_| ClientError::MissingToken)?
            .clone();
        match snapshot.as_ref() {
            State::Connected(inventory) | State::Revalidating(inventory) => Ok(inventory.clone()),
            State::Revoked => Err(ClientError::MissingToken),
            _ => Err(ClientError::Sse(
                "The device stream is disconnected.".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wrath_core::ThingId;

    #[tokio::test]
    async fn a_late_fetch_cannot_wake_readers_after_an_invalidation_or_revocation() {
        let index = McpIndex::default();
        index.dirty();
        let first = index.state.borrow().clone();
        index.dirty();
        let second = index.state.borrow().clone();
        assert!(index
            .publish(&first, Inventory::default(), &mut Pending::default())
            .is_none());
        let mut read = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut read => panic!("obsolete generation was published"),
            () = std::future::ready(()) => {}
        }
        let current = index
            .publish(&second, Inventory::default(), &mut Pending::default())
            .unwrap();
        assert!(Arc::ptr_eq(&read.await.unwrap(), &current));
        index.dirty();
        let third = index.state.borrow().clone();
        index.invalidate(Invalidation::Revoked);
        assert!(index
            .publish(&third, Inventory::default(), &mut Pending::default())
            .is_none());
        index.invalidate(Invalidation::Disconnected(None));
        index.reseed();
        assert!(matches!(index.read().await, Err(ClientError::MissingToken)));
    }

    #[tokio::test]
    async fn reports_preserve_readers_and_changed_bounds_fence_the_old_policy() {
        use wrath_core::{Origin, Path, PrincipalId, SchemaName};
        let lamp = ThingId::mint();
        let path = "/home/den/lamp";
        let directory = |max: f64| {
            Inventory::new(serde_json::from_value(json!({
                "devices": [{
                    "id": lamp.id, "path": path, "name":"Lamp", "room":"Den",
                    "integration":"sim", "kind":"light", "available":true,
                    "summary":"On, 50%", "state":{"on":true,"brightness":0.5},
                    "capabilities":["switch@1","brightness@1"]
                }],
                "policies": [{
                    "id":lamp.id, "hazard":"normal", "retained":["switch@1","brightness@1"],
                    "readings":{"switch":{"on":true},"brightness":{"level":0.5,"max":max}},
                    "commands":[{"schema":"brightness@1","plan":{
                        "revision":{"thing_id":lamp,"state_rev":1},"hazard":"normal",
                        "gate":{"gate":"allow"},"rate_remaining":null,"active_override":null,"now_ms":1,
                        "clamps":[{"field":"level","min":0.0,"max":max,"integral":false}]
                    }}]
                }]
            })).unwrap()).unwrap()
        };
        let report = |level: f64, max: f64| {
            Event::fact(
                lamp,
                Path::new(path).unwrap(),
                SchemaName::parse("brightness@1").unwrap(),
                json!({"level":level,"max":max}),
                PrincipalId::root(),
                Origin::Adapter,
            )
        };
        let index = McpIndex::default();
        let mut pending = Pending::default();
        index.reseed();
        let ticket = index.state.borrow().clone();
        for _ in 0..500 {
            index.observe(&report(0.6, 0.8), &mut pending);
        }
        assert_eq!(pending.latest.len(), 1);
        let initial = index
            .publish(&ticket, directory(0.8), &mut pending)
            .unwrap();
        index.observe(&report(0.7, 0.8), &mut pending);
        assert_eq!(initial.devices[0].summary, "On, 60%");
        assert_eq!(index.read().await.unwrap().devices[0].summary, "On, 70%");
        index.observe(&report(0.5, 0.6), &mut pending);
        let changed = index.state.borrow().clone();
        assert!(matches!(*changed, State::Refreshing(_)));
        let fresh = index
            .publish(&changed, directory(0.6), &mut pending)
            .unwrap();
        assert_eq!(fresh.commands(&fresh.devices[0])[0].plan.clamps[0].max, 0.6);

        // A slow command can finish after a disconnect. A stale conflict
        // cannot start an orphaned fetch without a connected pump.
        index.invalidate(Invalidation::Disconnected(None));
        index.dirty();
        assert!(matches!(index.read().await, Err(ClientError::Sse(_))));
    }

    #[test]
    fn read_only_lease_needs_a_policy_refresh_even_without_a_command_clock() {
        let sensor = ThingId::mint();
        let inventory = Inventory::new(serde_json::from_value(json!({
            "devices": [],
            "policies":[{"id":sensor.id,"hazard":"normal","commands":[],"active_override":{
                "thing_id":sensor,"started_at_ms":1,"expires_at_ms":300001,"anchor_rev":3
            }}]
        })).unwrap()).unwrap();
        assert!(inventory.next_expiry().is_some());
        assert!(Inventory::default().next_expiry().is_none());
    }

    #[test]
    fn late_health_does_not_follow_a_reused_path() {
        let old = ThingId::mint();
        let replacement = old.mint_replacement();
        let path = "/home/den/lamp";
        let response = serde_json::from_value(json!({
            "devices": [{
                "id": replacement.id, "path": path, "name":"Lamp", "room":"Den",
                "integration":"sim", "kind":"switch", "available":true, "summary":"On",
                "state":{"on":true}, "capabilities":["switch@1"]
            }]
        }))
        .unwrap();
        let mut inventory = Inventory::new(response).unwrap();
        let mut health = json!({"subject_path":path, "state":"offline"});
        assert!(DeviceHealth::deserialize(&health).is_err());
        assert!(!inventory.devices[0].state.contains_key("liveness"));
        health["subject_thing_id"] = json!(old.to_string());
        inventory.record_health(&DeviceHealth::deserialize(&health).unwrap());
        assert!(!inventory.devices[0].state.contains_key("liveness"));
        health["subject_thing_id"] = json!(replacement.to_string());
        inventory.record_health(&DeviceHealth::deserialize(&health).unwrap());
        assert_eq!(inventory.devices[0].state["liveness"], "offline");
    }

    #[test]
    fn unseeded_policy_triggers_refresh_instead_of_wiping_offline_state() {
        use wrath_core::{Origin, Path, PrincipalId, SchemaName};
        let lamp = ThingId::mint();
        let path = "/home/den/lamp";
        let directory = Inventory::new(
            serde_json::from_value(json!({
                "devices": [{
                    "id": lamp.id, "path": path, "name": "Lamp", "room": "Den",
                    "integration": "sim", "kind": "light", "available": false,
                    "summary": "Offline", "state": {"on": true, "brightness": 0.5},
                    "capabilities": ["switch@1", "brightness@1", "availability@1"]
                }],
                "policies": [{
                    "id": lamp.id, "hazard": "normal", "commands": []
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let index = McpIndex::default();
        let mut pending = Pending::default();
        index.reseed();
        let ticket = index.state.borrow().clone();
        index.publish(&ticket, directory, &mut pending).unwrap();
        assert!(!index.refreshing());

        let fact = Event::fact(
            lamp,
            Path::new(path).unwrap(),
            SchemaName::parse("brightness@1").unwrap(),
            json!({"level": 0.7}),
            PrincipalId::root(),
            Origin::Adapter,
        );
        index.observe(&fact, &mut pending);
        assert!(index.refreshing());
        let cached = index.labels();
        assert!(!cached.devices[0].available);
        assert_eq!(cached.devices[0].summary, "Offline");
        assert_eq!(cached.devices[0].state["on"], true);
        assert_eq!(cached.devices[0].state["brightness"], 0.5);
    }

    #[tokio::test]
    async fn overlapping_unseeded_reports_publish_without_blocking_readers() {
        use wrath_core::{Origin, Path, PrincipalId, SchemaName};
        let lamp = ThingId::mint();
        let path = "/home/den/lamp";
        let directory = |available: bool, summary: &str, brightness: f64| {
            Inventory::new(
                serde_json::from_value(json!({
                    "devices": [{
                        "id": lamp.id, "path": path, "name": "Lamp", "room": "Den",
                        "integration": "sim", "kind": "light", "available": available,
                        "summary": summary, "state": {"on": true, "brightness": brightness},
                        "capabilities": ["switch@1", "brightness@1", "availability@1"]
                    }],
                    "policies": [{
                        "id": lamp.id, "hazard": "normal", "commands": []
                    }]
                }))
                .unwrap(),
            )
            .unwrap()
        };
        let report = |id: ThingId, level: f64| {
            Event::fact(
                id,
                Path::new(path).unwrap(),
                SchemaName::parse("brightness@1").unwrap(),
                json!({"level": level}),
                PrincipalId::root(),
                Origin::Adapter,
            )
        };

        let index = McpIndex::default();
        let mut pending = Pending::default();
        index.reseed();
        let first_ticket = index.state.borrow().clone();
        let mut waiting = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("read resolved before the initial snapshot"),
            () = std::future::ready(()) => {}
        }

        // Telemetry arriving during the initial fetch must not reject it or wipe offline state.
        index.observe(&report(lamp, 0.6), &mut pending);
        index.observe(&report(lamp, 0.7), &mut pending);
        let first = index
            .publish(&first_ticket, directory(false, "Offline", 0.5), &mut pending)
            .expect("overlapping unseeded report must not reject the fetched snapshot");
        assert!(pending.latest.is_empty());
        assert!(index.refreshing());

        // Even if another unseeded report lands before the waiting reader is polled,
        // the reader still makes progress and sees the published snapshot intact.
        index.observe(&report(lamp, 0.8), &mut pending);
        let seen = waiting.await.unwrap();
        assert!(Arc::ptr_eq(&seen, &first));
        assert!(!seen.devices[0].available);
        assert_eq!(seen.devices[0].summary, "Offline");
        assert_eq!(seen.devices[0].state["brightness"], 0.5);

        // Continuous overlapping telemetry still publishes every fetched generation.
        for step in 1_u32..=5 {
            let ticket = index.state.borrow().clone();
            let level = 0.5 + f64::from(step) * 0.05;
            index.observe(&report(lamp, level), &mut pending);
            let summary = format!("Step {step}");
            let published = index
                .publish(&ticket, directory(true, &summary, level), &mut pending)
                .expect("each fetch must publish despite overlapping unseeded telemetry");
            assert!(index.refreshing());
            let current = index.read().await.unwrap();
            assert!(Arc::ptr_eq(&current, &published));
            assert_eq!(current.devices[0].summary, summary);
        }

        // A changed identity during background revalidation still fences readers.
        let stale_ticket = index.state.borrow().clone();
        let replacement = lamp.mint_replacement();
        index.observe(&report(replacement, 0.9), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Refreshing(_)));
        assert!(index
            .publish(&stale_ticket, directory(true, "Stale", 0.8), &mut pending)
            .is_none());
        let mut fenced = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut fenced => panic!("identity change must fence readers until refetched"),
            () = std::future::ready(()) => {}
        }

        // Once a fetch finishes with no overlapping unseeded report, revalidation settles.
        let final_ticket = index.state.borrow().clone();
        let settled = index
            .publish(&final_ticket, directory(true, "On, 90%", 0.9), &mut pending)
            .unwrap();
        assert!(!index.refreshing());
        assert!(Arc::ptr_eq(&fenced.await.unwrap(), &settled));
    }

    #[tokio::test]
    async fn unseeded_bounds_fence_changes_without_livelocking_unchanged_reports() {
        use wrath_core::{Origin, Path, PrincipalId, SchemaName};
        let lamp = ThingId::mint();
        let path = "/home/den/lamp";
        let directory = |max: f64, summary: &str| {
            Inventory::new(
                serde_json::from_value(json!({
                    "devices": [{
                        "id": lamp.id, "path": path, "name": "Lamp", "room": "Den",
                        "integration": "sim", "kind": "light", "available": true,
                        "summary": summary, "state": {"on": true, "brightness": 0.5},
                        "capabilities": ["switch@1", "brightness@1"]
                    }],
                    "policies": [{
                        "id": lamp.id, "hazard": "normal",
                        "commands": [{"schema": "brightness@1", "plan": {
                            "revision": {"thing_id": lamp, "state_rev": 1}, "hazard": "normal",
                            "gate": {"gate": "allow"}, "rate_remaining": null,
                            "active_override": null, "now_ms": 1,
                            "clamps": [{"field": "level", "min": 0.0, "max": max, "integral": false}]
                        }}]
                    }]
                }))
                .unwrap(),
            )
            .unwrap()
        };
        let report = |level: f64, max: f64| {
            Event::fact(
                lamp,
                Path::new(path).unwrap(),
                SchemaName::parse("brightness@1").unwrap(),
                json!({"level": level, "max": max}),
                PrincipalId::root(),
                Origin::Adapter,
            )
        };

        let index = McpIndex::default();
        let mut pending = Pending::default();
        index.reseed();
        let initial_ticket = index.state.borrow().clone();
        let mut waiting = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("read resolved before the initial snapshot"),
            () = std::future::ready(()) => {}
        }

        // Repeated unchanged bounds during the initial fetch must publish without livelocking.
        index.observe(&report(0.6, 0.8), &mut pending);
        index.observe(&report(0.7, 0.8), &mut pending);
        let initial = index
            .publish(&initial_ticket, directory(0.8, "On, 50%"), &mut pending)
            .expect("unchanged unseeded bounds must not reject the initial snapshot");
        assert!(matches!(&**index.state.borrow(), State::Revalidating(_)));
        let seen = waiting.await.unwrap();
        assert!(Arc::ptr_eq(&seen, &initial));
        assert_eq!(seen.commands(&seen.devices[0])[0].plan.clamps[0].max, 0.8);

        // Repeated unchanged bounds during background revalidation keep readers unfenced.
        for step in 1_u32..=3 {
            let ticket = index.state.borrow().clone();
            let level = 0.5 + f64::from(step) * 0.05;
            index.observe(&report(level, 0.8), &mut pending);
            assert!(matches!(&**index.state.borrow(), State::Revalidating(_)));
            let summary = format!("Step {step}");
            let published = index
                .publish(&ticket, directory(0.8, &summary), &mut pending)
                .expect("repeated unchanged unseeded bounds must publish");
            let current = index.read().await.unwrap();
            assert!(Arc::ptr_eq(&current, &published));
            assert_eq!(current.devices[0].summary, summary);
        }

        // Lowering max from 0.8 to 0.6 during revalidation fences the old 0.8 clamp.
        let stale_ticket = index.state.borrow().clone();
        index.observe(&report(0.5, 0.6), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Refreshing(_)));
        assert!(index
            .publish(&stale_ticket, directory(0.8, "Stale"), &mut pending)
            .is_none());
        let mut fenced = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut fenced => panic!("changed unseeded bound must fence the old 0.8 clamp"),
            () = std::future::ready(()) => {}
        }

        // Repeated reports carrying the new 0.6 bound during refresh do not block publication.
        let fresh_ticket = index.state.borrow().clone();
        index.observe(&report(0.4, 0.6), &mut pending);
        index.observe(&report(0.5, 0.6), &mut pending);
        let lowered = index
            .publish(&fresh_ticket, directory(0.6, "On, 50%"), &mut pending)
            .expect("repeated new bound must publish once fetched");
        let after = fenced.await.unwrap();
        assert!(Arc::ptr_eq(&after, &lowered));
        assert_eq!(after.commands(&after.devices[0])[0].plan.clamps[0].max, 0.6);

        // Settle to Connected, then verify a bound change fences immediately and a second
        // change staged during the refresh rejects the intermediate stale snapshot.
        let settle_ticket = index.state.borrow().clone();
        index
            .publish(&settle_ticket, directory(0.6, "Settled"), &mut pending)
            .unwrap();
        assert!(!index.refreshing());
        index.observe(&report(0.3, 0.4), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Refreshing(_)));
        let inflight_ticket = index.state.borrow().clone();
        index.observe(&report(0.2, 0.3), &mut pending);
        assert!(index
            .publish(&inflight_ticket, directory(0.4, "Stale 0.4"), &mut pending)
            .is_none());
        let mut refenced = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut refenced => panic!("bound changed during refresh must stay fenced"),
            () = std::future::ready(()) => {}
        }
        let next_ticket = index.state.borrow().clone();
        index.observe(&report(0.2, 0.3), &mut pending);
        let tightened = index
            .publish(&next_ticket, directory(0.3, "On, 20%"), &mut pending)
            .expect("repeated 0.3 bound must publish after refetch");
        assert_eq!(
            refenced.await.unwrap().commands(&tightened.devices[0])[0].plan.clamps[0].max,
            0.3
        );

        // A repeated bound wider than the hub's rule cap fences once, then publishes cleanly.
        let capped_stale = index.state.borrow().clone();
        index.observe(&report(0.5, 2.0), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Refreshing(_)));
        assert!(index
            .publish(&capped_stale, directory(0.3, "Stale 0.3"), &mut pending)
            .is_none());
        let capped_ticket = index.state.borrow().clone();
        index.observe(&report(0.6, 2.0), &mut pending);
        index.observe(&report(0.7, 2.0), &mut pending);
        let capped = index
            .publish(&capped_ticket, directory(1.0, "Capped"), &mut pending)
            .expect("repeated capped bound must not livelock refreshes");
        assert_eq!(capped.commands(&capped.devices[0])[0].plan.clamps[0].max, 1.0);
        index.observe(&report(0.8, 2.0), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Revalidating(_)));
    }

    #[tokio::test]
    async fn unseeded_bounds_reversal_during_superseded_fetch_still_fences_retightening() {
        use wrath_core::{Origin, Path, PrincipalId, SchemaName};
        let lamp = ThingId::mint();
        let path = "/home/den/lamp";
        let directory = |min: f64, max: f64, summary: &str| {
            Inventory::new(
                serde_json::from_value(json!({
                    "devices": [{
                        "id": lamp.id, "path": path, "name": "Lamp", "room": "Den",
                        "integration": "sim", "kind": "light", "available": true,
                        "summary": summary, "state": {"on": true, "brightness": 0.5},
                        "capabilities": ["switch@1", "brightness@1"]
                    }],
                    "policies": [{
                        "id": lamp.id, "hazard": "normal",
                        "commands": [{"schema": "brightness@1", "plan": {
                            "revision": {"thing_id": lamp, "state_rev": 1}, "hazard": "normal",
                            "gate": {"gate": "allow"}, "rate_remaining": null,
                            "active_override": null, "now_ms": 1,
                            "clamps": [{"field": "level", "min": min, "max": max, "integral": false}]
                        }}]
                    }]
                }))
                .unwrap(),
            )
            .unwrap()
        };
        let report = |payload: Value| {
            Event::fact(
                lamp,
                Path::new(path).unwrap(),
                SchemaName::parse("brightness@1").unwrap(),
                payload,
                PrincipalId::root(),
                Origin::Adapter,
            )
        };

        let index = McpIndex::default();
        let mut pending = Pending::default();
        index.reseed();
        let initial_ticket = index.state.borrow().clone();
        index.observe(&report(json!({"level": 0.5, "max": 0.8})), &mut pending);
        index
            .publish(&initial_ticket, directory(0.0, 0.8, "Initial"), &mut pending)
            .unwrap();
        assert!(matches!(&**index.state.borrow(), State::Revalidating(_)));

        // During revalidation, report max 0.6 then 0.8 before the superseded fetch completes.
        let superseded_ticket = index.state.borrow().clone();
        index.observe(&report(json!({"level": 0.5, "max": 0.6})), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Refreshing(_)));
        index.observe(&report(json!({"level": 0.5, "max": 0.8})), &mut pending);
        assert!(index
            .publish(&superseded_ticket, directory(0.0, 0.8, "Superseded"), &mut pending)
            .is_none());
        assert!(pending.latest.is_empty());

        // The next fetch publishes the 0.8 clamp and must drop the stale observed 0.6.
        let next_ticket = index.state.borrow().clone();
        let restored = index
            .publish(&next_ticket, directory(0.0, 0.8, "Restored 0.8"), &mut pending)
            .unwrap();
        assert_eq!(restored.commands(&restored.devices[0])[0].plan.clamps[0].max, 0.8);
        assert!(matches!(&**index.state.borrow(), State::Connected(_)));

        // A subsequent 0.6 report must fence the 0.8 clamp rather than matching stale 0.6.
        index.observe(&report(json!({"level": 0.5, "max": 0.6})), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Refreshing(_)));
        let mut fenced = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut fenced => panic!("retightened max 0.6 must fence the 0.8 clamp"),
            () = std::future::ready(()) => {}
        }
        let retighten_ticket = index.state.borrow().clone();
        let tightened = index
            .publish(&retighten_ticket, directory(0.2, 0.6, "Tightened 0.6"), &mut pending)
            .unwrap();
        assert_eq!(
            fenced.await.unwrap().commands(&tightened.devices[0])[0].plan.clamps[0].max,
            0.6
        );

        // Symmetric minimum reversal: 0.4 then 0.2 before the superseded fetch completes.
        index.observe(&report(json!({"level": 0.4, "min": 0.2})), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Revalidating(_)));
        let superseded_min = index.state.borrow().clone();
        index.observe(&report(json!({"level": 0.4, "min": 0.4})), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Refreshing(_)));
        index.observe(&report(json!({"level": 0.4, "min": 0.2})), &mut pending);
        assert!(index
            .publish(&superseded_min, directory(0.2, 0.6, "Superseded min"), &mut pending)
            .is_none());
        assert!(pending.latest.is_empty());

        let restored_min_ticket = index.state.borrow().clone();
        let restored_min = index
            .publish(&restored_min_ticket, directory(0.2, 0.6, "Restored 0.2"), &mut pending)
            .unwrap();
        assert_eq!(restored_min.commands(&restored_min.devices[0])[0].plan.clamps[0].min, 0.2);

        index.observe(&report(json!({"level": 0.4, "min": 0.4})), &mut pending);
        assert!(matches!(&**index.state.borrow(), State::Refreshing(_)));
        let mut min_fenced = std::pin::pin!(index.read());
        tokio::select! {
            biased;
            _ = &mut min_fenced => panic!("retightened min 0.4 must fence the 0.2 clamp"),
            () = std::future::ready(()) => {}
        }
        let final_ticket = index.state.borrow().clone();
        let final_inv = index
            .publish(&final_ticket, directory(0.4, 0.6, "Tightened 0.4"), &mut pending)
            .unwrap();
        assert_eq!(
            min_fenced.await.unwrap().commands(&final_inv.devices[0])[0].plan.clamps[0].min,
            0.4
        );
    }
}
