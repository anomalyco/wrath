//! Pure functional evaluation core for declarative Flows:
//! predicate filtering, transforms (`template`, `map`, `coalesce`, `debounce`,
//! `pipeline`) with bounded LRU state and monotonic taint accumulation, and
//! causality-/provenance-preserving derived event construction.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, FixedOffset, Timelike, Utc};

use crate::zone::HomeZone;
use serde_json::{Map, Value};
use wrath_adapter_sdk::wrath_core::{CorrelationId, Event, EventKind, Origin, Path, PrincipalId, Provenance, ThingId};

use crate::spec::{
    DayOfWeek, DebounceMode, EmitAction, EventKindMatch, FieldMapping, FilterPredicate, FlowSpec,
    MapOp, TimeZoneSpec, TransformSpec,
};
use crate::script::ScriptStep;

/// Maximum number of distinct keys tracked per flow in coalesce or debounce state.
pub const MAX_STATE_KEYS: usize = 4_096;

/// Maximum number of fields stored inside a single coalesce bucket.
pub const MAX_COALESCE_FIELDS: usize = 128;

/// Maximum serialized JSON byte size permitted for a single coalesce bucket.
pub const MAX_COALESCE_ENTRY_BYTES: usize = 64 * 1024;

/// Bounded LRU cache evicting the least-recently-used key when `capacity` is reached.
#[derive(Debug, Clone)]
pub struct BoundedLru<K, V> {
    capacity: usize,
    tick: u64,
    entries: HashMap<K, (V, u64)>,
}

impl<K: Eq + Hash + Clone, V> BoundedLru<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn evict_one_lru(&mut self) -> Option<V> {
        let lru_key = self
            .entries
            .iter()
            .min_by_key(|(_, (_, ts))| *ts)
            .map(|(k, _)| k.clone())?;
        self.entries.remove(&lru_key).map(|(value, _)| value)
    }

    fn evict_lru_if_full(&mut self) {
        while self.entries.len() >= self.capacity {
            if self.evict_one_lru().is_none() {
                break;
            }
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if self.entries.contains_key(key) {
            let t = self.next_tick();
            let entry = self.entries.get_mut(key).expect("checked above");
            entry.1 = t;
            Some(&mut entry.0)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: K, value: V) {
        if !self.entries.contains_key(&key) {
            self.evict_lru_if_full();
        }
        let t = self.next_tick();
        self.entries.insert(key, (value, t));
    }

    pub fn get_or_insert_with(&mut self, key: K, make: impl FnOnce() -> V) -> &mut V {
        if !self.entries.contains_key(&key) {
            self.evict_lru_if_full();
            let t = self.next_tick();
            self.entries.insert(key.clone(), (make(), t));
        } else {
            let t = self.next_tick();
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.1 = t;
            }
        }
        &mut self.entries.get_mut(&key).expect("present after insert").0
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        self.entries.remove(key).map(|(value, _)| value)
    }

    fn remove_where(&mut self, mut predicate: impl FnMut(&K, &V) -> bool) -> Vec<K> {
        let mut removed = Vec::new();
        self.entries.retain(|key, (value, _)| {
            if predicate(key, value) {
                removed.push(key.clone());
                false
            } else {
                true
            }
        });
        removed
    }
}

/// Resolves a field inside `value` using either RFC 6901 JSON Pointer (`/a/b/0`)
/// or dot-separated path (`a.b.0`).
pub fn resolve_field<'a>(value: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() {
        return Some(value);
    }
    if pointer.starts_with('/') {
        return value.pointer(pointer);
    }
    let mut current = value;
    for seg in pointer.split('.') {
        match current {
            Value::Object(map) => {
                current = map.get(seg)?;
            }
            Value::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

/// Evaluates all [`FilterPredicate`]s (logical AND) over `event`, reading local times in
/// `zone`.
pub fn evaluate_predicates(predicates: &[FilterPredicate], event: &Event, zone: &HomeZone) -> bool {
    predicates
        .iter()
        .all(|pred| evaluate_predicate_on_payload(pred, event, &event.payload, zone))
}

/// Evaluates a single [`FilterPredicate`] over `event`, reading local times in `zone`.
pub fn evaluate_predicate(pred: &FilterPredicate, event: &Event, zone: &HomeZone) -> bool {
    evaluate_predicate_on_payload(pred, event, &event.payload, zone)
}

/// Evaluates a single [`FilterPredicate`] over `event` using an explicit `payload` view
/// (useful when `TransformSpec::Hold` follows an earlier transform in a `Pipeline`),
/// reading local times in `zone`.
pub fn evaluate_predicate_on_payload(
    pred: &FilterPredicate,
    event: &Event,
    payload: &Value,
    zone: &HomeZone,
) -> bool {
    match pred {
        FilterPredicate::FieldEquals { pointer, value } => resolve_field(payload, pointer) == Some(value),
        FilterPredicate::FieldNotEquals { pointer, value } => {
            resolve_field(payload, pointer) != Some(value)
        }
        FilterPredicate::FieldExists { pointer } => {
            matches!(resolve_field(payload, pointer), Some(v) if !v.is_null())
        }
        FilterPredicate::GreaterThan { pointer, threshold } => resolve_field(payload, pointer)
            .and_then(Value::as_f64)
            .is_some_and(|v| v > *threshold),
        FilterPredicate::GreaterOrEqual { pointer, threshold } => resolve_field(payload, pointer)
            .and_then(Value::as_f64)
            .is_some_and(|v| v >= *threshold),
        FilterPredicate::LessThan { pointer, threshold } => resolve_field(payload, pointer)
            .and_then(Value::as_f64)
            .is_some_and(|v| v < *threshold),
        FilterPredicate::LessOrEqual { pointer, threshold } => resolve_field(payload, pointer)
            .and_then(Value::as_f64)
            .is_some_and(|v| v <= *threshold),
        FilterPredicate::Contains { pointer, substring } => resolve_field(payload, pointer)
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains(substring.as_str())),
        FilterPredicate::OriginIs { origin } => event.provenance().origin == *origin,
        FilterPredicate::EventKindIs { kind } => matches!(
            (&event.kind, kind),
            (EventKind::Fact, EventKindMatch::Fact)
                | (EventKind::Request { .. }, EventKindMatch::Request)
                | (EventKind::Response { .. }, EventKindMatch::Response)
                | (EventKind::Rejection { .. }, EventKindMatch::Rejection)
        ),
        FilterPredicate::TimeOfDay {
            hour,
            minute,
            end_hour,
            end_minute,
            timezone,
            timestamp_pointer,
        } => evaluate_time_of_day(
            event,
            payload,
            *hour,
            *minute,
            *end_hour,
            *end_minute,
            *timezone,
            timestamp_pointer.as_deref(),
            zone,
        ),
        FilterPredicate::DayOfWeek {
            days,
            timezone,
            timestamp_pointer,
        } => event_time(event, payload, timestamp_pointer.as_deref())
            .and_then(|utc| local_weekday(utc, *timezone, zone))
            .is_some_and(|day| days.contains(&day)),
        FilterPredicate::TimestampAhead {
            pointer,
            from_ms,
            to_ms,
            timestamp_pointer,
        } => {
            let Some(now) = event_time(event, payload, timestamp_pointer.as_deref()) else {
                return false;
            };
            let Some(target) = resolve_field(payload, pointer)
                .and_then(Value::as_str)
                .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
            else {
                return false;
            };
            let ahead = target
                .with_timezone(&Utc)
                .signed_duration_since(now)
                .num_milliseconds();
            ahead >= *from_ms && ahead < *to_ms
        }
        FilterPredicate::Not { predicate } => {
            !evaluate_predicate_on_payload(predicate, event, payload, zone)
        }
        FilterPredicate::Any { predicates } => predicates
            .iter()
            .any(|p| evaluate_predicate_on_payload(p, event, payload, zone)),
        FilterPredicate::All { predicates } => predicates
            .iter()
            .all(|p| evaluate_predicate_on_payload(p, event, payload, zone)),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_time_of_day(
    event: &Event,
    payload: &Value,
    hour: u8,
    minute: u8,
    end_hour: Option<u8>,
    end_minute: Option<u8>,
    timezone: TimeZoneSpec,
    timestamp_pointer: Option<&str>,
    zone: &HomeZone,
) -> bool {
    if hour > 23 || minute > 59 {
        return false;
    }

    let Some(utc_ts) = event_time(event, payload, timestamp_pointer) else {
        return false;
    };

    let (curr_h, curr_m) = match timezone {
        TimeZoneSpec::Utc => (utc_ts.hour(), utc_ts.minute()),
        // An exact time in the home's zone runs once a day across a clock change: the first
        // time when the clocks go back, the end of the jump when they go forward past it.
        TimeZoneSpec::Local if end_hour.is_none() && end_minute.is_none() => {
            return zone.exact_minute_matches(utc_ts, hour, minute);
        }
        TimeZoneSpec::Local => zone.hour_minute(utc_ts),
        TimeZoneSpec::FixedOffset { offset_minutes } => {
            let Some(offset) = offset_minutes
                .checked_mul(60)
                .and_then(FixedOffset::east_opt)
            else {
                return false;
            };
            let shifted = utc_ts.with_timezone(&offset);
            (shifted.hour(), shifted.minute())
        }
    };

    let current_mod = curr_h * 60 + curr_m;
    let start_mod = u32::from(hour) * 60 + u32::from(minute);

    match (end_hour, end_minute) {
        (Some(eh), Some(em)) => {
            if eh > 23 || em > 59 {
                return false;
            }
            let end_mod = u32::from(eh) * 60 + u32::from(em);
            if start_mod == end_mod {
                current_mod == start_mod
            } else if start_mod < end_mod {
                current_mod >= start_mod && current_mod < end_mod
            } else {
                // Overnight wrap across midnight (e.g. 22:00..06:00).
                current_mod >= start_mod || current_mod < end_mod
            }
        }
        (None, None) => current_mod == start_mod,
        _ => false,
    }
}

/// The time an event happened, as time predicates read it: the RFC 3339 timestamp at
/// `timestamp_pointer` when given (missing or invalid means no time), else the payload's
/// `emitted_at` (used by `clock.tick@1`) when valid, else the event's own timestamp.
fn event_time(event: &Event, payload: &Value, timestamp_pointer: Option<&str>) -> Option<DateTime<Utc>> {
    if let Some(ptr) = timestamp_pointer {
        let raw = resolve_field(payload, ptr).and_then(Value::as_str)?;
        return DateTime::parse_from_rfc3339(raw)
            .ok()
            .map(|parsed| parsed.with_timezone(&Utc));
    }
    Some(
        resolve_field(payload, "emitted_at")
            .and_then(Value::as_str)
            .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or(event.timestamp),
    )
}

/// The day of the week `utc` falls on in `timezone` (`Local` being the home's `zone`).
fn local_weekday(utc: DateTime<Utc>, timezone: TimeZoneSpec, zone: &HomeZone) -> Option<DayOfWeek> {
    let day = match timezone {
        TimeZoneSpec::Utc => utc.weekday(),
        TimeZoneSpec::Local => zone.weekday(utc),
        TimeZoneSpec::FixedOffset { offset_minutes } => {
            let offset = offset_minutes.checked_mul(60).and_then(FixedOffset::east_opt)?;
            utc.with_timezone(&offset).weekday()
        }
    };
    Some(DayOfWeek::from_chrono(day))
}

/// Coalesce state bucket maintaining both merged fields and accumulated monotonic taint.
#[derive(Debug, Clone)]
struct CoalesceBucket {
    fields: Map<String, Value>,
    accumulated_provenance: Provenance,
}

impl CoalesceBucket {
    fn new(initial_provenance: Provenance) -> Self {
        Self {
            fields: Map::new(),
            accumulated_provenance: initial_provenance,
        }
    }

    fn insert_bounded(&mut self, key: String, val: Value) {
        if !self.fields.contains_key(&key) && self.fields.len() >= MAX_COALESCE_FIELDS {
            return;
        }
        let prev = self.fields.insert(key.clone(), val);
        let serialized_len = serde_json::to_vec(&self.fields).map(|b| b.len()).unwrap_or(usize::MAX);
        if serialized_len > MAX_COALESCE_ENTRY_BYTES {
            match prev {
                Some(old) => {
                    self.fields.insert(key, old);
                }
                None => {
                    self.fields.remove(&key);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum MonotonicMark {
    Instant(Instant),
    Elapsed(Duration),
}

impl MonotonicMark {
    fn elapsed_since(self, earlier: Self) -> Duration {
        match (self, earlier) {
            (Self::Instant(now), Self::Instant(prev)) => now.saturating_duration_since(prev),
            (Self::Elapsed(now), Self::Elapsed(prev)) => now.saturating_sub(prev),
            _ => Duration::MAX,
        }
    }
}

type HoldKey = (StepPath, String);

/// A specific timer generation of an upstream `Hold` key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct HoldOwner {
    key: HoldKey,
    generation: u64,
}

impl HoldOwner {
    fn matches(&self, parent: &HoldKey, generation: Option<u64>) -> bool {
        self.key == *parent && generation.is_none_or(|g| self.generation == g)
    }
}

/// Upstream `Hold` cancellation dependencies for a single timer generation.
///
/// Tracks exact owners within the flow's state-key budget. On overflow it transitions
/// monotonically to [`Self::Overflowed`], failing closed by cancelling on any upstream
/// cancellation at a contributing `StepPath` instead of silently dropping an active parent.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CancelParents {
    Exact(HashSet<HoldOwner>),
    Overflowed(BTreeSet<StepPath>),
}

impl CancelParents {
    fn empty() -> Self {
        Self::Exact(HashSet::new())
    }

    fn single(owner: HoldOwner) -> Self {
        Self::Exact(HashSet::from([owner]))
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Exact(owners) => owners.is_empty(),
            Self::Overflowed(paths) => paths.is_empty(),
        }
    }

    fn exact_len(&self) -> usize {
        match self {
            Self::Exact(owners) => owners.len(),
            Self::Overflowed(_) => 0,
        }
    }

    fn matches(&self, parent: &HoldKey, generation: Option<u64>) -> bool {
        match self {
            Self::Exact(owners) => owners.iter().any(|owner| owner.matches(parent, generation)),
            Self::Overflowed(paths) => paths.contains(&parent.0),
        }
    }

    fn overflow_with(&mut self, extra: impl IntoIterator<Item = StepPath>, total_deps: &mut usize) {
        match self {
            Self::Exact(owners) => {
                let mut paths: BTreeSet<StepPath> =
                    owners.iter().map(|existing| existing.key.0.clone()).collect();
                paths.extend(extra);
                *total_deps = total_deps.saturating_sub(owners.len());
                *self = Self::Overflowed(paths);
            }
            Self::Overflowed(paths) => paths.extend(extra),
        }
    }

    fn insert(&mut self, owner: HoldOwner, total_deps: &mut usize, max_total_deps: usize) {
        match self {
            Self::Exact(owners) if owners.contains(&owner) => {}
            Self::Exact(owners) if *total_deps < max_total_deps => {
                owners.insert(owner);
                *total_deps += 1;
            }
            Self::Exact(_) | Self::Overflowed(_) => {
                self.overflow_with(std::iter::once(owner.key.0), total_deps);
            }
        }
    }

    /// Merges `other` (whose exact entries are already excluded from `total_deps`) into `self`.
    fn merge_from(&mut self, other: Self, total_deps: &mut usize, max_total_deps: usize) {
        match other {
            Self::Exact(owners) => {
                for owner in owners {
                    self.insert(owner, total_deps, max_total_deps);
                }
            }
            Self::Overflowed(paths) => self.overflow_with(paths, total_deps),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldKeyState {
    Idle,
    Armed,
    Fired,
}

#[derive(Debug, Clone)]
enum HoldLifecycle {
    /// Optional parents of the generation just completed via `reset_hold_idle`, kept solely to
    /// relay cancellation to downstream steps of that generation without owning later ones.
    Idle(Option<CancelParents>),
    Armed(CancelParents),
    Fired(CancelParents),
}

#[derive(Debug, Clone)]
struct HoldEntry {
    generation: u64,
    lifecycle: HoldLifecycle,
}

impl HoldEntry {
    fn idle() -> Self {
        Self { generation: 0, lifecycle: HoldLifecycle::Idle(None) }
    }

    fn state(&self) -> HoldKeyState {
        match &self.lifecycle {
            HoldLifecycle::Idle(_) => HoldKeyState::Idle,
            HoldLifecycle::Armed(_) => HoldKeyState::Armed,
            HoldLifecycle::Fired(_) => HoldKeyState::Fired,
        }
    }

    fn exact_dep_count(&self) -> usize {
        match &self.lifecycle {
            HoldLifecycle::Idle(retired) => retired.as_ref().map_or(0, CancelParents::exact_len),
            HoldLifecycle::Armed(parents) | HoldLifecycle::Fired(parents) => parents.exact_len(),
        }
    }
}

/// Collision-free address of a transform node inside a (possibly nested) `Pipeline`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StepPath(Box<[usize]>);

impl StepPath {
    /// Address of the root transform of a flow.
    pub fn root() -> Self {
        Self(Box::new([]))
    }

    /// Address of the `idx`-th child step inside a `Pipeline` at `self`.
    pub fn child(&self, idx: usize) -> Self {
        let mut next = Vec::with_capacity(self.0.len() + 1);
        next.extend_from_slice(&self.0);
        next.push(idx);
        Self(next.into_boxed_slice())
    }
}

impl fmt::Display for StepPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("root");
        }
        for (i, seg) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{seg}")?;
        }
        Ok(())
    }
}

/// Kind-tagged, collision-free timer key for a deferred `Debounce` or `Hold` step.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeferredKey {
    Debounce(StepPath, String),
    Hold(StepPath, String),
}

impl fmt::Display for DeferredKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Debounce(path, key) => write!(f, "debounce:{path}:{key}"),
            Self::Hold(path, key) => write!(f, "hold:{path}:{key}"),
        }
    }
}

/// A remaining `Pipeline` step paired with its original [`StepPath`] for continuation.
#[derive(Debug, Clone, PartialEq)]
pub struct ContinuationStep {
    pub path: StepPath,
    pub spec: TransformSpec,
    cancel_parents: CancelParents,
}

/// Bounded runtime state maintained per active Flow for `Coalesce`, `Debounce`, and `Hold` transforms.
#[derive(Debug, Clone)]
pub struct FlowRuntimeState {
    coalesced: BoundedLru<(StepPath, String), CoalesceBucket>,
    debounce_last_emitted: BoundedLru<(StepPath, String), MonotonicMark>,
    debounce_cancel_owners: BoundedLru<(StepPath, String), CancelParents>,
    debounce_dep_count: usize,
    hold_states: BoundedLru<HoldKey, HoldEntry>,
    hold_dep_count: usize,
    has_hold_deps: bool,
}

impl Default for FlowRuntimeState {
    fn default() -> Self {
        Self::with_capacity(MAX_STATE_KEYS)
    }
}

impl FlowRuntimeState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a `FlowRuntimeState` with a custom LRU key cap (useful for unit tests).
    pub fn with_capacity(max_keys: usize) -> Self {
        Self {
            coalesced: BoundedLru::new(max_keys),
            debounce_last_emitted: BoundedLru::new(max_keys),
            debounce_cancel_owners: BoundedLru::new(max_keys),
            debounce_dep_count: 0,
            hold_states: BoundedLru::new(max_keys),
            hold_dep_count: 0,
            has_hold_deps: false,
        }
    }

    /// Returns the number of active coalesce buckets tracked.
    pub fn coalesce_bucket_count(&self) -> usize {
        self.coalesced.len()
    }

    /// Returns the number of active debounce keys tracked.
    pub fn debounce_key_count(&self) -> usize {
        self.debounce_last_emitted.len()
    }

    /// Returns the number of active hold keys tracked.
    pub fn hold_key_count(&self) -> usize {
        self.hold_states.len()
    }

    #[cfg(test)]
    pub(crate) fn debounce_dep_count(&self) -> usize {
        self.debounce_dep_count
    }

    fn debug_assert_dep_counts(&self) {
        debug_assert_eq!(
            self.debounce_dep_count,
            self.debounce_cancel_owners
                .entries
                .values()
                .map(|(parents, _)| parents.exact_len())
                .sum::<usize>(),
        );
        debug_assert_eq!(
            self.hold_dep_count,
            self.hold_states
                .entries
                .values()
                .map(|(entry, _)| entry.exact_dep_count())
                .sum::<usize>(),
        );
    }

    fn adjust_dep_count(&mut self, before: usize, after: usize) {
        self.hold_dep_count = self.hold_dep_count.saturating_sub(before).saturating_add(after);
    }

    fn hold_entry_mut(&mut self, key: HoldKey) -> &mut HoldEntry {
        if !self.hold_states.entries.contains_key(&key) {
            while self.hold_states.entries.len() >= self.hold_states.capacity {
                let Some(evicted) = self.hold_states.evict_one_lru() else {
                    break;
                };
                self.hold_dep_count = self.hold_dep_count.saturating_sub(evicted.exact_dep_count());
            }
        }
        self.hold_states.get_or_insert_with(key, HoldEntry::idle)
    }

    fn hold_generation(&self, key: &HoldKey) -> u64 {
        self.hold_states.entries.get(key).map_or(0, |(entry, _)| entry.generation)
    }

    fn transition_hold(&mut self, key: HoldKey, step: impl FnOnce(&mut HoldEntry, HoldLifecycle)) {
        let entry = self.hold_entry_mut(key);
        let before = entry.exact_dep_count();
        let prev = std::mem::replace(&mut entry.lifecycle, HoldLifecycle::Idle(None));
        step(entry, prev);
        let after = entry.exact_dep_count();
        self.adjust_dep_count(before, after);
    }

    fn arm_hold(&mut self, key: HoldKey) {
        self.transition_hold(key, |entry, _| {
            entry.generation = entry.generation.wrapping_add(1);
            entry.lifecycle = HoldLifecycle::Armed(CancelParents::empty());
        });
    }

    /// Marks a hold key as fired (when `retrigger == false`, prevents re-arming until predicate turns false).
    pub fn mark_hold_fired(&mut self, step_path: &StepPath, group_key: &str) {
        self.transition_hold((step_path.clone(), group_key.to_string()), |entry, prev| {
            let parents = match prev {
                HoldLifecycle::Armed(p) | HoldLifecycle::Fired(p) => p,
                HoldLifecycle::Idle(_) => CancelParents::empty(),
            };
            entry.lifecycle = HoldLifecycle::Fired(parents);
        });
    }

    /// Resets a hold key back to idle (e.g. after firing with `retrigger == true`).
    pub fn reset_hold_idle(&mut self, step_path: &StepPath, group_key: &str) {
        self.transition_hold((step_path.clone(), group_key.to_string()), |entry, prev| {
            let retired = match prev {
                HoldLifecycle::Armed(p) | HoldLifecycle::Fired(p) => (!p.is_empty()).then_some(p),
                HoldLifecycle::Idle(_) => None,
            };
            entry.lifecycle = HoldLifecycle::Idle(retired);
        });
    }

    /// Releases cancellation ownership tracked for a trailing debounce timer once it fires or is
    /// evicted, returning its exact dependency slots to the flow's budget.
    pub fn release_debounce(&mut self, step_path: &StepPath, group_key: &str) {
        if self.debounce_cancel_owners.is_empty() {
            debug_assert_eq!(self.debounce_dep_count, 0);
            return;
        }
        if let Some(prev) = self
            .debounce_cancel_owners
            .remove(&(step_path.clone(), group_key.to_string()))
        {
            self.debounce_dep_count = self.debounce_dep_count.saturating_sub(prev.exact_len());
        }
        self.debug_assert_dep_counts();
    }

    /// Expands `incoming` with the generation-matching transitive ancestry stored in
    /// `hold_states`, consuming retired `Idle` parents so ownership transfers to downstream
    /// steps and continuations without staying pinned on the completed hold key.
    fn resolve_cancel_parents(&mut self, incoming: &CancelParents) -> CancelParents {
        let CancelParents::Exact(owners) = incoming else {
            return incoming.clone();
        };
        if owners.is_empty() {
            return CancelParents::empty();
        }
        let max_deps = self.hold_states.capacity;
        let mut local_deps = 0usize;
        let mut resolved = CancelParents::empty();
        for owner in owners {
            resolved.insert(owner.clone(), &mut local_deps, max_deps);
            let inherited = self.hold_states.entries.get_mut(&owner.key).and_then(|(entry, _)| {
                if entry.generation != owner.generation {
                    return None;
                }
                match &mut entry.lifecycle {
                    HoldLifecycle::Idle(retired) => retired.take().map(|p| (p, true)),
                    HoldLifecycle::Armed(p) | HoldLifecycle::Fired(p) => {
                        (!p.is_empty()).then(|| (p.clone(), false))
                    }
                }
            });
            if let Some((parents, taken)) = inherited {
                if taken {
                    self.hold_dep_count = self.hold_dep_count.saturating_sub(parents.exact_len());
                }
                resolved.merge_from(parents, &mut local_deps, max_deps);
            }
        }
        resolved
    }

    fn record_hold_parents(&mut self, child: HoldKey, incoming: &CancelParents) {
        if incoming.is_empty()
            || matches!(
                incoming,
                CancelParents::Exact(owners) if owners.iter().all(|owner| owner.key == child)
            )
        {
            return;
        }
        self.has_hold_deps = true;
        let max_deps = self.hold_states.capacity;
        let _ = self.hold_entry_mut(child.clone());
        if let Some(entry) = self.hold_states.get_mut(&child) {
            match &mut entry.lifecycle {
                HoldLifecycle::Armed(parents) | HoldLifecycle::Fired(parents) => match incoming {
                    CancelParents::Exact(owners) => {
                        for owner in owners {
                            if owner.key != child {
                                parents.insert(owner.clone(), &mut self.hold_dep_count, max_deps);
                            }
                        }
                    }
                    CancelParents::Overflowed(paths) => {
                        parents.overflow_with(paths.iter().cloned(), &mut self.hold_dep_count);
                    }
                },
                HoldLifecycle::Idle(_) => {}
            }
        }
    }

    fn record_debounce_parents(&mut self, key: (StepPath, String), incoming: &CancelParents) {
        if let Some(prev) = self.debounce_cancel_owners.remove(&key) {
            self.debounce_dep_count = self.debounce_dep_count.saturating_sub(prev.exact_len());
        }
        if incoming.is_empty() {
            self.debug_assert_dep_counts();
            return;
        }
        while self.debounce_cancel_owners.entries.len() >= self.debounce_cancel_owners.capacity {
            let Some(evicted) = self.debounce_cancel_owners.evict_one_lru() else {
                break;
            };
            self.debounce_dep_count = self.debounce_dep_count.saturating_sub(evicted.exact_len());
        }
        let max_deps = self.debounce_cancel_owners.capacity;
        let mut stored = CancelParents::empty();
        stored.merge_from(incoming.clone(), &mut self.debounce_dep_count, max_deps);
        self.debounce_cancel_owners.insert(key, stored);
        self.debug_assert_dep_counts();
    }

    /// Resets `root` and every downstream `Hold` transitively spawned by it back to `Idle`,
    /// returning `root` followed by all cancelled downstream `Debounce` and `Hold` keys in
    /// deterministic order.
    fn cancel_hold_and_dependents(&mut self, root: HoldKey) -> Vec<DeferredKey> {
        self.transition_hold(root.clone(), |_, _| {});

        // `None` matches every generation of the root hold because its predicate just turned false;
        // `Some(generation)` scopes transitive cancellations to the cancelled timer generation.
        let mut queue: Vec<(HoldKey, Option<u64>)> = vec![(root.clone(), None)];
        let mut descendants = Vec::new();
        let mut cursor = 0;
        while cursor < queue.len() {
            let (parent, parent_gen) = queue[cursor].clone();
            cursor += 1;

            if !self.debounce_cancel_owners.is_empty() {
                let mut removed_deps = 0usize;
                for (path, key) in self.debounce_cancel_owners.remove_where(|_, owners| {
                    if owners.matches(&parent, parent_gen) {
                        removed_deps += owners.exact_len();
                        true
                    } else {
                        false
                    }
                }) {
                    descendants.push(DeferredKey::Debounce(path, key));
                }
                self.debounce_dep_count = self.debounce_dep_count.saturating_sub(removed_deps);
            }

            if self.has_hold_deps {
                let mut child_holds = Vec::new();
                let mut relayed = Vec::new();
                for (child_key, (entry, _)) in &mut self.hold_states.entries {
                    let matched_active = match &entry.lifecycle {
                        HoldLifecycle::Armed(p) | HoldLifecycle::Fired(p) => {
                            p.matches(&parent, parent_gen)
                        }
                        HoldLifecycle::Idle(_) => false,
                    };
                    if matched_active {
                        self.hold_dep_count =
                            self.hold_dep_count.saturating_sub(entry.exact_dep_count());
                        entry.lifecycle = HoldLifecycle::Idle(None);
                        child_holds.push((child_key.clone(), entry.generation));
                    } else if let HoldLifecycle::Idle(retired) = &mut entry.lifecycle {
                        if retired.as_ref().is_some_and(|p| p.matches(&parent, parent_gen)) {
                            if let Some(p) = retired.take() {
                                self.hold_dep_count =
                                    self.hold_dep_count.saturating_sub(p.exact_len());
                            }
                            relayed.push((child_key.clone(), entry.generation));
                        }
                    }
                }
                child_holds.sort();
                for (child, generation) in child_holds {
                    descendants.push(DeferredKey::Hold(child.0.clone(), child.1.clone()));
                    queue.push((child, Some(generation)));
                }
                relayed.sort();
                for (child, generation) in relayed {
                    queue.push((child, Some(generation)));
                }
            }
        }

        self.debug_assert_dep_counts();
        descendants.sort();
        let mut keys = Vec::with_capacity(1 + descendants.len());
        keys.push(DeferredKey::Hold(root.0, root.1));
        keys.extend(descendants);
        keys
    }
}

/// Result of applying a [`TransformSpec`] to an incoming event.
#[derive(Debug, Clone, PartialEq)]
pub enum TransformOutcome {
    /// Emit immediately with the transformed payload and monotonically accumulated provenance.
    Emit {
        payload: Value,
        provenance: Provenance,
    },
    /// Suppress emission (e.g. `coalesce` unchanged or `leading` debounce suppressed).
    Suppressed,
    /// Defer emission for `delay_ms` (used by `trailing` debounce); once the timer fires,
    /// apply any `remaining_steps` before emitting while preserving accumulated `provenance`.
    Deferred {
        key: DeferredKey,
        delay_ms: u64,
        payload: Value,
        provenance: Provenance,
        remaining_steps: Vec<ContinuationStep>,
    },
    /// Arms a cancellable `Hold` timer for `delay_ms` on `key`.
    HoldArmed {
        key: DeferredKey,
        step_path: StepPath,
        group_key: String,
        retrigger: bool,
        delay_ms: u64,
        payload: Value,
        provenance: Provenance,
        remaining_steps: Vec<ContinuationStep>,
    },
    /// Keeps an already-armed `Hold` timer's original deadline while updating payload
    /// and monotonically merging provenance taint.
    HoldRefreshed {
        key: DeferredKey,
        payload: Value,
        provenance: Provenance,
    },
    /// Immediately cancels an armed `Hold` timer (and any downstream deferred `Debounce` or
    /// `Hold` timers it spawned) because its predicate evaluated `false`.
    HoldCancelled { keys: Vec<DeferredKey> },
    /// Hands a bounded multi-step Script to the runtime executor (live) or to the
    /// dry-run simulator, carrying the current payload, monotonically accumulated
    /// provenance, and any remaining pipeline steps to apply afterwards.
    Script {
        steps: Vec<ScriptStep>,
        payload: Value,
        provenance: Provenance,
        remaining_steps: Vec<ContinuationStep>,
    },
}

/// Pure transform step over `(state, event, payload)` using the current local monotonic `Instant`.
pub fn apply_transform(
    spec: &TransformSpec,
    state: &mut FlowRuntimeState,
    event: &Event,
    input_payload: Value,
    zone: &HomeZone,
) -> TransformOutcome {
    apply_transform_at_instant(
        spec,
        state,
        event,
        input_payload,
        event.provenance(),
        Instant::now(),
        zone,
    )
}

/// Deterministic transform step accepting explicit `base_provenance` and local monotonic `now`.
pub fn apply_transform_at_instant(
    spec: &TransformSpec,
    state: &mut FlowRuntimeState,
    event: &Event,
    input_payload: Value,
    base_provenance: Provenance,
    now: Instant,
    zone: &HomeZone,
) -> TransformOutcome {
    let outcome = apply_transform_inner(
        spec,
        &StepPath::root(),
        state,
        event,
        input_payload,
        base_provenance,
        MonotonicMark::Instant(now),
        zone,
    );
    finish_outcome(outcome, state, &CancelParents::empty())
}

/// Deterministic transform step driven by an injectable [`crate::FlowClock`] elapsed `Duration`.
pub fn apply_transform_at_elapsed(
    spec: &TransformSpec,
    state: &mut FlowRuntimeState,
    event: &Event,
    input_payload: Value,
    base_provenance: Provenance,
    elapsed: Duration,
    zone: &HomeZone,
) -> TransformOutcome {
    let outcome = apply_transform_inner(
        spec,
        &StepPath::root(),
        state,
        event,
        input_payload,
        base_provenance,
        MonotonicMark::Elapsed(elapsed),
        zone,
    );
    finish_outcome(outcome, state, &CancelParents::empty())
}

/// Resumes remaining pipeline steps captured in a deferred, hold, or script [`TransformOutcome`],
/// preserving each step's original [`StepPath`] so stateful keys never collide with earlier steps.
pub fn apply_continuation_at_elapsed(
    steps: &[ContinuationStep],
    state: &mut FlowRuntimeState,
    event: &Event,
    input_payload: Value,
    base_provenance: Provenance,
    elapsed: Duration,
    zone: &HomeZone,
) -> TransformOutcome {
    let cancel_parents = steps.first().map_or_else(CancelParents::empty, |step| {
        state.resolve_cancel_parents(&step.cancel_parents)
    });
    let mut current_payload = input_payload;
    let mut current_provenance = base_provenance;
    let now = MonotonicMark::Elapsed(elapsed);
    for (idx, step) in steps.iter().enumerate() {
        let mut outcome = apply_transform_inner(
            &step.spec,
            &step.path,
            state,
            event,
            current_payload,
            current_provenance,
            now,
            zone,
        );
        match outcome {
            TransformOutcome::Emit { payload, provenance } => {
                current_payload = payload;
                current_provenance = current_provenance.merge_parent(&provenance);
            }
            TransformOutcome::Deferred { ref mut remaining_steps, ref mut provenance, .. }
            | TransformOutcome::HoldArmed { ref mut remaining_steps, ref mut provenance, .. }
            | TransformOutcome::Script { ref mut remaining_steps, ref mut provenance, .. } => {
                remaining_steps.extend_from_slice(&steps[idx + 1..]);
                *provenance = current_provenance.merge_parent(provenance);
                return finish_outcome(outcome, state, &cancel_parents);
            }
            TransformOutcome::HoldRefreshed { ref mut provenance, .. } => {
                *provenance = current_provenance.merge_parent(provenance);
                return finish_outcome(outcome, state, &cancel_parents);
            }
            TransformOutcome::HoldCancelled { .. } | TransformOutcome::Suppressed => {
                return outcome;
            }
        }
    }
    TransformOutcome::Emit {
        payload: current_payload,
        provenance: current_provenance,
    }
}

fn stamp_cancel_parents(steps: &mut [ContinuationStep], parents: &CancelParents) {
    for step in steps {
        step.cancel_parents = parents.clone();
    }
}

/// Records downstream cancellation ownership for any deferred `Debounce` or `Hold` produced while
/// resuming an upstream `Hold`, and stamps upstream `Hold` ancestry onto any continuation steps.
fn finish_outcome(
    mut outcome: TransformOutcome,
    state: &mut FlowRuntimeState,
    cancel_parents: &CancelParents,
) -> TransformOutcome {
    match &mut outcome {
        TransformOutcome::Deferred {
            key: DeferredKey::Debounce(path, group_key),
            remaining_steps,
            ..
        } => {
            let bucket_key = (path.clone(), group_key.clone());
            state.record_debounce_parents(bucket_key, cancel_parents);
            stamp_cancel_parents(remaining_steps, cancel_parents);
        }
        TransformOutcome::Deferred { remaining_steps, .. }
        | TransformOutcome::Script { remaining_steps, .. } => {
            stamp_cancel_parents(remaining_steps, cancel_parents);
        }
        TransformOutcome::HoldArmed {
            step_path,
            group_key,
            remaining_steps,
            ..
        } => {
            let hold_key = (step_path.clone(), group_key.clone());
            state.record_hold_parents(hold_key.clone(), cancel_parents);
            let generation = state.hold_generation(&hold_key);
            let owner = CancelParents::single(HoldOwner { key: hold_key, generation });
            stamp_cancel_parents(remaining_steps, &owner);
        }
        TransformOutcome::HoldRefreshed {
            key: DeferredKey::Hold(path, group_key),
            ..
        } => {
            state.record_hold_parents((path.clone(), group_key.clone()), cancel_parents);
        }
        TransformOutcome::HoldRefreshed { .. }
        | TransformOutcome::Emit { .. }
        | TransformOutcome::Suppressed
        | TransformOutcome::HoldCancelled { .. } => {}
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
fn apply_transform_inner(
    spec: &TransformSpec,
    step_path: &StepPath,
    state: &mut FlowRuntimeState,
    event: &Event,
    input_payload: Value,
    base_provenance: Provenance,
    now: MonotonicMark,
    zone: &HomeZone,
) -> TransformOutcome {
    match spec {
        TransformSpec::Identity => TransformOutcome::Emit {
            payload: input_payload,
            provenance: base_provenance,
        },
        TransformSpec::Template { template } => TransformOutcome::Emit {
            payload: render_template(template, event, &input_payload),
            provenance: base_provenance,
        },
        TransformSpec::Map {
            mappings,
            preserve_unmapped,
        } => TransformOutcome::Emit {
            payload: apply_map(mappings, *preserve_unmapped, &input_payload),
            provenance: base_provenance,
        },
        TransformSpec::Coalesce {
            key_pointer,
            fields,
            emit_on_change_only,
        } => {
            let key = extract_group_key(key_pointer.as_deref(), event, &input_payload);
            let bucket = state
                .coalesced
                .get_or_insert_with((step_path.clone(), key), || CoalesceBucket::new(base_provenance));

            // Monotonically accumulate provenance across all events contributing to this bucket
            // so tainted fields from earlier events NEVER emit as untainted!
            bucket.accumulated_provenance =
                bucket.accumulated_provenance.merge_parent(&base_provenance);
            let combined_provenance = base_provenance.merge_parent(&bucket.accumulated_provenance);

            let previous = if *emit_on_change_only {
                Some(bucket.fields.clone())
            } else {
                None
            };

            if let Value::Object(obj) = &input_payload {
                if fields.is_empty() {
                    for (k, v) in obj {
                        if !v.is_null() {
                            bucket.insert_bounded(k.clone(), v.clone());
                        }
                    }
                } else {
                    for field in fields {
                        if let Some(v) = obj.get(field) {
                            if !v.is_null() {
                                bucket.insert_bounded(field.clone(), v.clone());
                            }
                        }
                    }
                }
            }

            if let Some(prev) = previous {
                if prev == bucket.fields {
                    return TransformOutcome::Suppressed;
                }
            }

            TransformOutcome::Emit {
                payload: Value::Object(bucket.fields.clone()),
                provenance: combined_provenance,
            }
        }
        TransformSpec::Debounce {
            window_ms,
            key_pointer,
            mode,
        } => {
            let key = extract_group_key(key_pointer.as_deref(), event, &input_payload);
            match mode {
                DebounceMode::Leading => {
                    // Use local monotonic clock (never emitter-supplied timestamps).
                    let window = Duration::from_millis(*window_ms);
                    let bucket_key = (step_path.clone(), key);
                    if let Some(&mut last) = state.debounce_last_emitted.get_mut(&bucket_key) {
                        if now.elapsed_since(last) < window {
                            return TransformOutcome::Suppressed;
                        }
                    }
                    state.debounce_last_emitted.insert(bucket_key, now);
                    TransformOutcome::Emit {
                        payload: input_payload,
                        provenance: base_provenance,
                    }
                }
                DebounceMode::Trailing => TransformOutcome::Deferred {
                    key: DeferredKey::Debounce(step_path.clone(), key),
                    delay_ms: *window_ms,
                    payload: input_payload,
                    provenance: base_provenance,
                    remaining_steps: Vec::new(),
                },
            }
        }
        TransformSpec::Hold {
            predicate,
            duration_ms,
            key_pointer,
            retrigger,
        } => {
            let group_key = extract_group_key(key_pointer.as_deref(), event, &input_payload);
            let deferred_key = DeferredKey::Hold(step_path.clone(), group_key.clone());
            let bucket_key = (step_path.clone(), group_key.clone());

            if evaluate_predicate_on_payload(predicate, event, &input_payload, zone) {
                let current = state
                    .hold_states
                    .get_mut(&bucket_key)
                    .map_or(HoldKeyState::Idle, |entry| entry.state());
                match (current, *retrigger) {
                    (HoldKeyState::Idle, _) | (HoldKeyState::Fired, true) => {
                        state.arm_hold(bucket_key);
                        TransformOutcome::HoldArmed {
                            key: deferred_key,
                            step_path: step_path.clone(),
                            group_key,
                            retrigger: *retrigger,
                            delay_ms: *duration_ms,
                            payload: input_payload,
                            provenance: base_provenance,
                            remaining_steps: Vec::new(),
                        }
                    }
                    (HoldKeyState::Armed, _) => TransformOutcome::HoldRefreshed {
                        key: deferred_key,
                        payload: input_payload,
                        provenance: base_provenance,
                    },
                    (HoldKeyState::Fired, false) => TransformOutcome::Suppressed,
                }
            } else {
                let keys = state.cancel_hold_and_dependents(bucket_key);
                TransformOutcome::HoldCancelled { keys }
            }
        }
        TransformSpec::Script { steps } => TransformOutcome::Script {
            steps: steps.clone(),
            payload: input_payload,
            provenance: base_provenance,
            remaining_steps: Vec::new(),
        },
        TransformSpec::Pipeline { steps } => {
            let mut current_payload = input_payload;
            let mut current_provenance = base_provenance;
            for (idx, step) in steps.iter().enumerate() {
                let nested_path = step_path.child(idx);
                let mut outcome = apply_transform_inner(
                    step,
                    &nested_path,
                    state,
                    event,
                    current_payload,
                    current_provenance,
                    now,
                    zone,
                );
                match outcome {
                    TransformOutcome::Emit { payload, provenance } => {
                        current_payload = payload;
                        current_provenance = current_provenance.merge_parent(&provenance);
                    }
                    TransformOutcome::Deferred { ref mut remaining_steps, ref mut provenance, .. }
                    | TransformOutcome::HoldArmed { ref mut remaining_steps, ref mut provenance, .. }
                    | TransformOutcome::Script { ref mut remaining_steps, ref mut provenance, .. } => {
                        remaining_steps.extend(steps[idx + 1..].iter().enumerate().map(
                            |(offset, spec)| ContinuationStep {
                                path: step_path.child(idx + 1 + offset),
                                spec: spec.clone(),
                                cancel_parents: CancelParents::empty(),
                            },
                        ));
                        *provenance = current_provenance.merge_parent(provenance);
                        return outcome;
                    }
                    TransformOutcome::HoldRefreshed { ref mut provenance, .. } => {
                        *provenance = current_provenance.merge_parent(provenance);
                        return outcome;
                    }
                    TransformOutcome::HoldCancelled { .. } | TransformOutcome::Suppressed => {
                        return outcome;
                    }
                }
            }
            TransformOutcome::Emit {
                payload: current_payload,
                provenance: current_provenance,
            }
        }
    }
}

fn apply_map(mappings: &[FieldMapping], preserve_unmapped: bool, input_payload: &Value) -> Value {
    let mut out = if preserve_unmapped {
        input_payload.as_object().cloned().unwrap_or_default()
    } else {
        Map::new()
    };
    for m in mappings {
        let source = m.from.as_deref().and_then(|ptr| resolve_field(input_payload, ptr));
        let value = match &m.op {
            MapOp::Constant { value } => Some(value.clone()),
            MapOp::Copy => source.cloned(),
            MapOp::Scale { factor, offset } => source
                .and_then(Value::as_f64)
                .and_then(|v| serde_json::Number::from_f64(v * factor + offset))
                .map(Value::Number),
            MapOp::ToString => source.map(|v| Value::String(json_value_to_string(v))),
        };
        if let Some(v) = value.or_else(|| m.default.clone()) {
            out.insert(m.to.clone(), v);
        }
    }
    Value::Object(out)
}


fn extract_group_key(key_pointer: Option<&str>, event: &Event, payload: &Value) -> String {
    if let Some(ptr) = key_pointer {
        if let Some(v) = resolve_field(payload, ptr) {
            return json_value_to_string(v);
        }
    }
    event.thing_id.to_string()
}

fn resolve_placeholder(expr: &str, event: &Event, payload: &Value) -> Option<Value> {
    let key = expr.trim();
    if key == "payload" {
        return Some(payload.clone());
    }
    if let Some(rest) = key.strip_prefix("payload.") {
        return resolve_field(payload, rest).cloned();
    }
    if let Some(rest) = key.strip_prefix("payload/") {
        return resolve_field(payload, &format!("/{rest}")).cloned();
    }
    match key {
        "event.id" => Some(Value::String(event.id.to_string())),
        "event.thing_id" => Some(Value::String(event.thing_id.to_string())),
        "event.path" => Some(Value::String(event.path.as_str().to_string())),
        "event.schema" => Some(Value::String(event.schema.as_str().to_string())),
        "event.emitter" => Some(Value::String(event.emitter.as_str().to_string())),
        "event.timestamp" => Some(Value::String(event.timestamp.to_rfc3339())),
        "event.trace_id" => Some(Value::String(event.causality.trace_id.to_string())),
        _ => None,
    }
}

fn json_value_to_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Renders a string template substituting `{{...}}` placeholders.
pub fn render_string_template(raw: &str, event: &Event, payload: &Value) -> String {
    let mut result = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("{{") {
        result.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let expr = &after_open[..end];
            if let Some(resolved) = resolve_placeholder(expr, event, payload) {
                result.push_str(&json_value_to_string(&resolved));
            }
            rest = &after_open[end + 2..];
        } else {
            result.push_str("{{");
            rest = after_open;
        }
    }
    result.push_str(rest);
    result
}

/// Recursively renders a JSON template over `event` and `payload`.
///
/// If a string value is an exact single placeholder such as `"{{payload.value}}"`,
/// the resolved JSON type (number, bool, object, array) is preserved verbatim.
pub fn render_template(template: &Value, event: &Event, payload: &Value) -> Value {
    match template {
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(inner) = trimmed
                .strip_prefix("{{")
                .and_then(|t| t.strip_suffix("}}"))
            {
                if !inner.contains("{{") && !inner.contains("}}") {
                    return resolve_placeholder(inner, event, payload).unwrap_or(Value::Null);
                }
            }
            Value::String(render_string_template(s, event, payload))
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| render_template(v, event, payload)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), render_template(v, event, payload));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Result of building derived events for a flow trigger.
#[derive(Debug)]
pub struct BuiltOutputs {
    pub events: Vec<Event>,
    pub unresolved_count: usize,
}

impl EmitAction {
    pub(crate) fn fields(
        &self,
    ) -> (
        &Path,
        &wrath_adapter_sdk::wrath_core::SchemaName,
        Option<u64>,
        Option<&Value>,
        Option<&str>,
    ) {
        match self {
            Self::EmitFact {
                target_path,
                schema,
                payload_override,
                idempotency_key_template,
            } => (
                target_path,
                schema,
                None,
                payload_override.as_ref(),
                idempotency_key_template.as_deref(),
            ),
            Self::EmitRequest {
                target_path,
                schema,
                deadline_ms,
                payload_override,
                idempotency_key_template,
            } => (
                target_path,
                schema,
                Some(*deadline_ms),
                payload_override.as_ref(),
                idempotency_key_template.as_deref(),
            ),
        }
    }
}

/// Builds derived output `Event`s for every [`EmitAction`] in `spec`.
///
/// - Always resolves target `ThingId` strictly from `target_path` via `resolve_thing`;
///   unresolved paths are skipped (never substituted with an unrelated `ThingId`).
/// - Preserves `causality` (`trace_id`, `caused_by`, decremented `hop_count`).
/// - Monotonically merges `trigger.provenance()` AND every provenance in `extra_provenances`
///   (such as `install_provenance` and coalesced bucket provenance) via `merge_parent`.
pub fn build_derived_events(
    spec: &FlowSpec,
    trigger: &Event,
    transformed_payload: &Value,
    emitter: &PrincipalId,
    resolve_thing: &dyn Fn(&Path) -> Option<ThingId>,
    extra_provenances: &[Provenance],
) -> BuiltOutputs {
    let mut events = Vec::with_capacity(spec.emit_actions.len());
    let mut unresolved_count = 0usize;

    for action in &spec.emit_actions {
        let Some(thing_id) = resolve_thing(action.target_path()) else {
            unresolved_count += 1;
            continue;
        };

        let (target, schema, deadline, template, key) = action.fields();
        let payload = template.map_or_else(
            || transformed_payload.clone(),
            |t| render_template(t, trigger, transformed_payload),
        );
        let kind = deadline.map_or(EventKind::Fact, |deadline_ms| EventKind::Request {
            correlation_id: CorrelationId::mint(),
            deadline_ms,
        });
        let mut ev = Event::derived_from(
            trigger,
            thing_id,
            target.clone(),
            schema.clone(),
            payload,
            kind,
            emitter.clone(),
            Origin::Adapter,
        );
        if let Some(template) = key {
            ev = ev.with_idempotency_key(render_string_template(
                template,
                trigger,
                transformed_payload,
            ));
        }

        // Monotonically merge all additional causal provenances (installer + coalesce buckets).
        for extra in extra_provenances {
            ev.inherit_taint(extra);
        }

        events.push(ev);
    }

    BuiltOutputs {
        events,
        unresolved_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::MAX_PIPELINE_STEPS;
    use serde_json::json;
    use wrath_adapter_sdk::wrath_core::SchemaName;

    fn sample_event(payload: Value) -> Event {
        Event::fact(
            ThingId::mint(),
            Path::new("/sensors/door").unwrap(),
            SchemaName::parse("contact@1").unwrap(),
            payload,
            PrincipalId::root(),
            Origin::Adapter,
        )
    }

    fn open_hold(duration_ms: u64, retrigger: bool) -> TransformSpec {
        TransformSpec::Hold {
            predicate: Box::new(FilterPredicate::FieldEquals {
                pointer: "open".to_string(),
                value: json!(true),
            }),
            duration_ms,
            key_pointer: None,
            retrigger,
        }
    }

    #[test]
    fn nested_pipeline_step_zero_does_not_collide_with_step_31() {
        let leading = || TransformSpec::Debounce {
            window_ms: 500,
            key_pointer: None,
            mode: DebounceMode::Leading,
        };
        let mut steps = Vec::with_capacity(MAX_PIPELINE_STEPS);
        steps.push(TransformSpec::Pipeline {
            steps: vec![leading()],
        });
        steps.extend(std::iter::repeat_n(TransformSpec::Identity, MAX_PIPELINE_STEPS - 2));
        steps.push(leading());
        assert_eq!(steps.len(), MAX_PIPELINE_STEPS);
        let pipeline = TransformSpec::Pipeline { steps };

        let ev = sample_event(json!({ "open": true }));
        let mut state = FlowRuntimeState::new();
        let first = apply_transform_at_elapsed(
            &pipeline,
            &mut state,
            &ev,
            ev.payload.clone(),
            ev.provenance(),
            Duration::from_millis(100),
            &HomeZone::System,
        );
        assert!(matches!(first, TransformOutcome::Emit { .. }));
        assert_eq!(state.debounce_key_count(), 2);

        let second = apply_transform_at_elapsed(
            &pipeline,
            &mut state,
            &ev,
            ev.payload.clone(),
            ev.provenance(),
            Duration::from_millis(200),
            &HomeZone::System,
        );
        assert_eq!(second, TransformOutcome::Suppressed);

        let coalesce = || TransformSpec::Coalesce {
            key_pointer: None,
            fields: vec!["open".to_string()],
            emit_on_change_only: true,
        };
        let mut csteps = Vec::with_capacity(MAX_PIPELINE_STEPS);
        csteps.push(TransformSpec::Pipeline {
            steps: vec![coalesce()],
        });
        csteps.extend(std::iter::repeat_n(TransformSpec::Identity, MAX_PIPELINE_STEPS - 2));
        csteps.push(coalesce());
        let cpipeline = TransformSpec::Pipeline { steps: csteps };

        let mut cstate = FlowRuntimeState::new();
        let cout = apply_transform_at_elapsed(
            &cpipeline,
            &mut cstate,
            &ev,
            ev.payload.clone(),
            ev.provenance(),
            Duration::from_millis(100),
            &HomeZone::System,
        );
        assert!(matches!(cout, TransformOutcome::Emit { .. }));
        assert_eq!(cstate.coalesce_bucket_count(), 2);
    }

    #[test]
    fn continuation_preserves_step_paths_for_chained_holds_and_debounces() {
        let pipeline = TransformSpec::Pipeline {
            steps: vec![
                TransformSpec::Pipeline {
                    steps: vec![open_hold(1_000, false), open_hold(2_000, true)],
                },
                open_hold(3_000, false),
            ],
        };
        let ev = sample_event(json!({ "open": true }));
        let mut state = FlowRuntimeState::new();

        let (key_a, path_a, group_key, rem_a) = match apply_transform_at_elapsed(
            &pipeline,
            &mut state,
            &ev,
            ev.payload.clone(),
            ev.provenance(),
            Duration::ZERO,
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed {
                key,
                step_path,
                group_key,
                remaining_steps,
                ..
            } => (key, step_path, group_key, remaining_steps),
            other => panic!("expected first HoldArmed, got {other:?}"),
        };
        assert_eq!(path_a, StepPath::root().child(0).child(0));
        assert_eq!(rem_a.len(), 2);
        assert_eq!(rem_a[0].path, StepPath::root().child(0).child(1));
        assert_eq!(rem_a[1].path, StepPath::root().child(1));

        state.mark_hold_fired(&path_a, &group_key);

        let (key_b, path_b, rem_b) = match apply_continuation_at_elapsed(
            &rem_a,
            &mut state,
            &ev,
            ev.payload.clone(),
            ev.provenance(),
            Duration::from_millis(1_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed {
                key,
                step_path,
                remaining_steps,
                ..
            } => (key, step_path, remaining_steps),
            other => panic!("expected second HoldArmed, got {other:?}"),
        };
        assert_eq!(path_b, StepPath::root().child(0).child(1));
        assert_ne!(key_a, key_b);
        assert_eq!(rem_b.len(), 1);
        assert_eq!(rem_b[0].path, StepPath::root().child(1));

        // Hold B (retrigger: true) must not overwrite Hold A's Fired latch.
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &ev,
                ev.payload.clone(),
                ev.provenance(),
                Duration::from_millis(1_500),
                &HomeZone::System,
            ),
            TransformOutcome::Suppressed
        );

        state.reset_hold_idle(&path_b, &group_key);
        match apply_continuation_at_elapsed(
            &rem_b,
            &mut state,
            &ev,
            ev.payload.clone(),
            ev.provenance(),
            Duration::from_millis(3_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed {
                key,
                step_path,
                remaining_steps,
                ..
            } => {
                assert_eq!(step_path, StepPath::root().child(1));
                assert_ne!(key, key_a);
                assert_ne!(key, key_b);
                assert!(remaining_steps.is_empty());
            }
            other => panic!("expected third HoldArmed, got {other:?}"),
        }
        assert_eq!(state.hold_key_count(), 3);

        // Chained trailing debounces also receive distinct keys.
        let trailing = || TransformSpec::Debounce {
            window_ms: 250,
            key_pointer: None,
            mode: DebounceMode::Trailing,
        };
        let dpipe = TransformSpec::Pipeline {
            steps: vec![trailing(), trailing()],
        };
        let mut dstate = FlowRuntimeState::new();
        let (dkey_1, drem) = match apply_transform_at_elapsed(
            &dpipe,
            &mut dstate,
            &ev,
            ev.payload.clone(),
            ev.provenance(),
            Duration::ZERO,
            &HomeZone::System,
        ) {
            TransformOutcome::Deferred {
                key,
                remaining_steps,
                ..
            } => (key, remaining_steps),
            other => panic!("expected first Deferred, got {other:?}"),
        };
        match apply_continuation_at_elapsed(
            &drem,
            &mut dstate,
            &ev,
            ev.payload.clone(),
            ev.provenance(),
            Duration::from_millis(250),
            &HomeZone::System,
        ) {
            TransformOutcome::Deferred {
                key: dkey_2,
                remaining_steps,
                ..
            } => {
                assert_ne!(dkey_1, dkey_2);
                assert!(remaining_steps.is_empty());
            }
            other => panic!("expected second Deferred, got {other:?}"),
        }
    }

    #[test]
    fn chained_holds_cancel_downstream_and_reset_latch_for_second_cycle() {
        let event_for = |thing_id, open| {
            Event::fact(
                thing_id,
                Path::new("/sensors/door").unwrap(),
                SchemaName::parse("contact@1").unwrap(),
                json!({ "open": open }),
                PrincipalId::root(),
                Origin::Adapter,
            )
        };
        let pipeline = TransformSpec::Pipeline {
            steps: vec![open_hold(1_000, false), open_hold(2_000, false)],
        };
        let door = ThingId::mint();
        let other_door = ThingId::mint();
        let open = event_for(door, true);
        let close = event_for(door, false);
        let other_open = event_for(other_door, true);
        let mut state = FlowRuntimeState::new();

        // t=0: arm A; t=1000: A fires and arms B.
        let (key_a, path_a, group_key, rem_a) = match apply_transform_at_elapsed(
            &pipeline,
            &mut state,
            &open,
            open.payload.clone(),
            open.provenance(),
            Duration::ZERO,
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { key, step_path, group_key, remaining_steps, .. } => {
                (key, step_path, group_key, remaining_steps)
            }
            other => panic!("expected HoldArmed A, got {other:?}"),
        };
        state.mark_hold_fired(&path_a, &group_key);
        let (key_b, path_b) = match apply_continuation_at_elapsed(
            &rem_a,
            &mut state,
            &open,
            open.payload.clone(),
            open.provenance(),
            Duration::from_millis(1_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { key, step_path, .. } => (key, step_path),
            other => panic!("expected HoldArmed B, got {other:?}"),
        };

        // Arm an unrelated door's A and B to confirm cancellation stays scoped to `door`.
        let (other_path_a, other_group_key, other_rem_a) = match apply_transform_at_elapsed(
            &pipeline,
            &mut state,
            &other_open,
            other_open.payload.clone(),
            other_open.provenance(),
            Duration::ZERO,
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                (step_path, group_key, remaining_steps)
            }
            other => panic!("expected other HoldArmed A, got {other:?}"),
        };
        state.mark_hold_fired(&other_path_a, &other_group_key);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &other_rem_a,
                &mut state,
                &other_open,
                other_open.payload.clone(),
                other_open.provenance(),
                Duration::from_millis(1_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));

        // t=1500: false cancels both A and B and resets B from Armed back to Idle.
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(1_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a.clone(), key_b.clone()] }
        );
        // Unrelated door's B remains Armed (refreshed, not re-armed).
        assert!(matches!(
            apply_continuation_at_elapsed(
                &other_rem_a,
                &mut state,
                &other_open,
                other_open.payload.clone(),
                other_open.provenance(),
                Duration::from_millis(1_600),
                &HomeZone::System,
            ),
            TransformOutcome::HoldRefreshed { .. }
        ));

        // Re-arm after cancellation and let both A and B fire.
        assert!(matches!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(2_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));
        state.mark_hold_fired(&path_a, &group_key);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_a,
                &mut state,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(3_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));
        state.mark_hold_fired(&path_b, &group_key);

        // False after B fires resets both Fired latches so a second cycle can re-arm B.
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(6_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a, key_b] }
        );
        assert!(matches!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(7_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));
        state.mark_hold_fired(&path_a, &group_key);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_a,
                &mut state,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(8_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));

        // Nested pipelines and continuations propagate cancellation strictly through tracked
        // downstream dependencies (not reconstructed from the false event).
        let nested = TransformSpec::Pipeline {
            steps: vec![
                TransformSpec::Pipeline {
                    steps: vec![open_hold(1_000, false), open_hold(2_000, false)],
                },
                open_hold(3_000, false),
            ],
        };
        let mut nstate = FlowRuntimeState::new();
        let expected = vec![
            DeferredKey::Hold(StepPath::root().child(0).child(0), group_key.clone()),
            DeferredKey::Hold(StepPath::root().child(0).child(1), group_key.clone()),
            DeferredKey::Hold(StepPath::root().child(1), group_key.clone()),
        ];
        assert_eq!(
            apply_transform_at_elapsed(
                &nested,
                &mut nstate,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::ZERO,
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![expected[0].clone()] }
        );

        let arm_nested_chain = |st: &mut FlowRuntimeState, base_ms: u64| -> Vec<ContinuationStep> {
            let (pa, ga, ra) = match apply_transform_at_elapsed(
                &nested,
                st,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(base_ms),
                &HomeZone::System,
            ) {
                TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                    (step_path, group_key, remaining_steps)
                }
                other => panic!("expected nested HoldArmed A, got {other:?}"),
            };
            st.mark_hold_fired(&pa, &ga);
            let (pb, gb, rb) = match apply_continuation_at_elapsed(
                &ra,
                st,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(base_ms + 1_000),
                &HomeZone::System,
            ) {
                TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                    (step_path, group_key, remaining_steps)
                }
                other => panic!("expected nested HoldArmed B, got {other:?}"),
            };
            st.mark_hold_fired(&pb, &gb);
            assert!(matches!(
                apply_continuation_at_elapsed(
                    &rb,
                    st,
                    &open,
                    open.payload.clone(),
                    open.provenance(),
                    Duration::from_millis(base_ms + 3_000),
                    &HomeZone::System,
                ),
                TransformOutcome::HoldArmed { .. }
            ));
            ra
        };

        let _ = arm_nested_chain(&mut nstate, 100);
        assert_eq!(
            apply_transform_at_elapsed(
                &nested,
                &mut nstate,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(3_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: expected.clone() }
        );

        let nrem_a = arm_nested_chain(&mut nstate, 4_000);
        assert_eq!(
            apply_continuation_at_elapsed(
                &nrem_a,
                &mut nstate,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(7_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: expected[1..].to_vec() }
        );
    }

    #[test]
    fn chained_hold_tracks_trailing_debounce_and_coalesce_dependencies() {
        let fact = |thing_id, payload| {
            Event::fact(
                thing_id,
                Path::new("/sensors/door").unwrap(),
                SchemaName::parse("contact@1").unwrap(),
                payload,
                PrincipalId::root(),
                Origin::Adapter,
            )
        };
        let door = ThingId::mint();
        let other_door = ThingId::mint();
        let group = door.to_string();

        // 1. Hold(1s) -> trailing Debounce(1s) -> Hold(2s): cancel both before and after debounce fires.
        let debounced = TransformSpec::Pipeline {
            steps: vec![
                open_hold(1_000, false),
                TransformSpec::Debounce {
                    window_ms: 1_000,
                    key_pointer: None,
                    mode: DebounceMode::Trailing,
                },
                open_hold(2_000, false),
            ],
        };
        let open = fact(door, json!({ "open": true }));
        let close = fact(door, json!({ "open": false }));
        let key_a = DeferredKey::Hold(StepPath::root().child(0), group.clone());
        let key_d = DeferredKey::Debounce(StepPath::root().child(1), group.clone());
        let key_b = DeferredKey::Hold(StepPath::root().child(2), group.clone());
        let mut dstate = FlowRuntimeState::new();

        let (pa, ga, rem_a) = match apply_transform_at_elapsed(
            &debounced,
            &mut dstate,
            &open,
            open.payload.clone(),
            open.provenance(),
            Duration::ZERO,
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                (step_path, group_key, remaining_steps)
            }
            other => panic!("expected HoldArmed A, got {other:?}"),
        };
        dstate.mark_hold_fired(&pa, &ga);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_a,
                &mut dstate,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(1_000),
                &HomeZone::System,
            ),
            TransformOutcome::Deferred { ref key, .. } if *key == key_d
        ));
        assert_eq!(
            apply_transform_at_elapsed(
                &debounced,
                &mut dstate,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(1_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a.clone(), key_d.clone()] }
        );

        // Next cycle: let debounce fire and arm B, then cancel at 4.5s; B must also be reset.
        let rem_a2 = match apply_transform_at_elapsed(
            &debounced,
            &mut dstate,
            &open,
            open.payload.clone(),
            open.provenance(),
            Duration::from_millis(2_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { remaining_steps, .. } => remaining_steps,
            other => panic!("expected re-armed HoldArmed A, got {other:?}"),
        };
        dstate.mark_hold_fired(&pa, &ga);
        let rem_d = match apply_continuation_at_elapsed(
            &rem_a2,
            &mut dstate,
            &open,
            open.payload.clone(),
            open.provenance(),
            Duration::from_millis(3_000),
            &HomeZone::System,
        ) {
            TransformOutcome::Deferred { remaining_steps, .. } => remaining_steps,
            other => panic!("expected Deferred D, got {other:?}"),
        };
        let pb = match apply_continuation_at_elapsed(
            &rem_d,
            &mut dstate,
            &open,
            open.payload.clone(),
            open.provenance(),
            Duration::from_millis(4_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { key, step_path, .. } if key == key_b => step_path,
            other => panic!("expected HoldArmed B, got {other:?}"),
        };
        assert_eq!(
            apply_transform_at_elapsed(
                &debounced,
                &mut dstate,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(4_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a.clone(), key_d, key_b] }
        );
        // B is back to Idle (re-arms rather than refreshing), and also resets after firing.
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_d,
                &mut dstate,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(5_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));
        dstate.mark_hold_fired(&pb, &ga);
        assert!(matches!(
            apply_transform_at_elapsed(
                &debounced,
                &mut dstate,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(6_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { .. }
        ));
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_d,
                &mut dstate,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(7_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));

        // 2. Hold(1s) -> Coalesce -> Hold(2s, key_pointer="room"): false without `room` cancels
        // the coalesced `kitchen` key, leaving `bedroom` armed.
        let coalesced = TransformSpec::Pipeline {
            steps: vec![
                open_hold(1_000, false),
                TransformSpec::Coalesce {
                    key_pointer: None,
                    fields: Vec::new(),
                    emit_on_change_only: false,
                },
                TransformSpec::Hold {
                    predicate: Box::new(FilterPredicate::FieldEquals {
                        pointer: "open".to_string(),
                        value: json!(true),
                    }),
                    duration_ms: 2_000,
                    key_pointer: Some("room".to_string()),
                    retrigger: false,
                },
            ],
        };
        let mut cstate = FlowRuntimeState::new();
        let kitchen_open = fact(door, json!({ "open": true, "room": "kitchen" }));
        let bedroom_open = fact(other_door, json!({ "open": true, "room": "bedroom" }));
        let key_kitchen = DeferredKey::Hold(StepPath::root().child(2), "kitchen".to_string());

        let (cpa, cga, crem_a) = match apply_transform_at_elapsed(
            &coalesced,
            &mut cstate,
            &kitchen_open,
            kitchen_open.payload.clone(),
            kitchen_open.provenance(),
            Duration::ZERO,
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                (step_path, group_key, remaining_steps)
            }
            other => panic!("expected HoldArmed kitchen A, got {other:?}"),
        };
        cstate.mark_hold_fired(&cpa, &cga);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &crem_a,
                &mut cstate,
                &kitchen_open,
                kitchen_open.payload.clone(),
                kitchen_open.provenance(),
                Duration::from_millis(1_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { ref key, .. } if *key == key_kitchen
        ));

        let (opa, oga, orem_a) = match apply_transform_at_elapsed(
            &coalesced,
            &mut cstate,
            &bedroom_open,
            bedroom_open.payload.clone(),
            bedroom_open.provenance(),
            Duration::ZERO,
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                (step_path, group_key, remaining_steps)
            }
            other => panic!("expected HoldArmed bedroom A, got {other:?}"),
        };
        cstate.mark_hold_fired(&opa, &oga);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &orem_a,
                &mut cstate,
                &bedroom_open,
                bedroom_open.payload.clone(),
                bedroom_open.provenance(),
                Duration::from_millis(1_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));

        assert_eq!(
            apply_transform_at_elapsed(
                &coalesced,
                &mut cstate,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(1_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a.clone(), key_kitchen.clone()] }
        );
        assert!(matches!(
            apply_continuation_at_elapsed(
                &orem_a,
                &mut cstate,
                &bedroom_open,
                bedroom_open.payload.clone(),
                bedroom_open.provenance(),
                Duration::from_millis(1_600),
                &HomeZone::System,
            ),
            TransformOutcome::HoldRefreshed { .. }
        ));
        // Re-opening without `room` coalesces `kitchen` and re-arms B (was reset to Idle).
        let crem_a2 = match apply_transform_at_elapsed(
            &coalesced,
            &mut cstate,
            &open,
            open.payload.clone(),
            open.provenance(),
            Duration::from_millis(2_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { remaining_steps, .. } => remaining_steps,
            other => panic!("expected HoldArmed kitchen A2, got {other:?}"),
        };
        cstate.mark_hold_fired(&cpa, &cga);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &crem_a2,
                &mut cstate,
                &open,
                open.payload.clone(),
                open.provenance(),
                Duration::from_millis(3_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { ref key, .. } if *key == key_kitchen
        ));

        // 3. Superseding a shared trailing debounce transfers cancellation ownership to the
        // latest upstream hold.
        let shared_debounce = TransformSpec::Pipeline {
            steps: vec![
                open_hold(1_000, false),
                TransformSpec::Debounce {
                    window_ms: 1_000,
                    key_pointer: Some("room".to_string()),
                    mode: DebounceMode::Trailing,
                },
            ],
        };
        let mut sstate = FlowRuntimeState::new();
        let other_kitchen_open = fact(other_door, json!({ "open": true, "room": "kitchen" }));
        let other_close = fact(other_door, json!({ "open": false }));
        let shared_d = DeferredKey::Debounce(StepPath::root().child(1), "kitchen".to_string());
        let other_key_a = DeferredKey::Hold(StepPath::root().child(0), other_door.to_string());

        for (ev, t) in [(&kitchen_open, 0), (&other_kitchen_open, 200)] {
            let (sp, sg, srem) = match apply_transform_at_elapsed(
                &shared_debounce,
                &mut sstate,
                ev,
                ev.payload.clone(),
                ev.provenance(),
                Duration::from_millis(t),
                &HomeZone::System,
            ) {
                TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                    (step_path, group_key, remaining_steps)
                }
                other => panic!("expected HoldArmed, got {other:?}"),
            };
            sstate.mark_hold_fired(&sp, &sg);
            assert!(matches!(
                apply_continuation_at_elapsed(
                    &srem,
                    &mut sstate,
                    ev,
                    ev.payload.clone(),
                    ev.provenance(),
                    Duration::from_millis(t + 1_000),
                    &HomeZone::System,
                ),
                TransformOutcome::Deferred { ref key, .. } if *key == shared_d
            ));
        }
        assert_eq!(
            apply_transform_at_elapsed(
                &shared_debounce,
                &mut sstate,
                &close,
                close.payload.clone(),
                close.provenance(),
                Duration::from_millis(1_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a] }
        );
        assert_eq!(
            apply_transform_at_elapsed(
                &shared_debounce,
                &mut sstate,
                &other_close,
                other_close.payload.clone(),
                other_close.provenance(),
                Duration::from_millis(1_600),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![other_key_a, shared_d] }
        );
    }

    #[test]
    fn retriggering_hold_scopes_cancel_parents_to_timer_generation() {
        let fact = |thing_id, payload| {
            Event::fact(
                thing_id,
                Path::new("/sensors/door").unwrap(),
                SchemaName::parse("contact@1").unwrap(),
                payload,
                PrincipalId::root(),
                Origin::Adapter,
            )
        };
        let room_hold = |duration_ms, retrigger| TransformSpec::Hold {
            predicate: Box::new(FilterPredicate::FieldEquals {
                pointer: "open".to_string(),
                value: json!(true),
            }),
            duration_ms,
            key_pointer: Some("room".to_string()),
            retrigger,
        };
        let pipeline = TransformSpec::Pipeline {
            steps: vec![open_hold(1_000, false), room_hold(2_000, true)],
        };
        let door1 = ThingId::mint();
        let door2 = ThingId::mint();
        let open1 = fact(door1, json!({ "open": true, "room": "kitchen" }));
        let open2 = fact(door2, json!({ "open": true, "room": "kitchen" }));
        let close1 = fact(door1, json!({ "open": false }));
        let close2 = fact(door2, json!({ "open": false }));
        let key_a1 = DeferredKey::Hold(StepPath::root().child(0), door1.to_string());
        let key_a2 = DeferredKey::Hold(StepPath::root().child(0), door2.to_string());
        let key_b = DeferredKey::Hold(StepPath::root().child(1), "kitchen".to_string());

        let arm_and_fire_a = |spec: &TransformSpec,
                              st: &mut FlowRuntimeState,
                              ev: &Event,
                              open_ms: u64|
         -> Vec<ContinuationStep> {
            let (pa, ga, rem) = match apply_transform_at_elapsed(
                spec,
                st,
                ev,
                ev.payload.clone(),
                ev.provenance(),
                Duration::from_millis(open_ms),
                &HomeZone::System,
            ) {
                TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                    (step_path, group_key, remaining_steps)
                }
                other => panic!("expected HoldArmed A, got {other:?}"),
            };
            st.mark_hold_fired(&pa, &ga);
            rem
        };

        // Door 1 opens at 0, arms B at 1s, B fires at 3s (reset_hold_idle).
        let mut state = FlowRuntimeState::new();
        let rem1 = arm_and_fire_a(&pipeline, &mut state, &open1, 0);
        let pb = match apply_continuation_at_elapsed(
            &rem1,
            &mut state,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(1_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { key, step_path, .. } if key == key_b => step_path,
            other => panic!("expected HoldArmed B for door1, got {other:?}"),
        };
        state.reset_hold_idle(&pb, "kitchen");

        // Door 2 opens at 4s, arming B's next generation at 5s (due at 7s).
        let rem2 = arm_and_fire_a(&pipeline, &mut state, &open2, 4_000);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem2,
                &mut state,
                &open2,
                open2.payload.clone(),
                open2.provenance(),
                Duration::from_millis(5_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { ref key, .. } if *key == key_b
        ));

        // Door 1 closes at 5.5s without `room`: must NOT cancel Door 2's B timer.
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close1,
                close1.payload.clone(),
                close1.provenance(),
                Duration::from_millis(5_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a1.clone()] }
        );
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem2,
                &mut state,
                &open2,
                open2.payload.clone(),
                open2.provenance(),
                Duration::from_millis(6_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldRefreshed { ref key, .. } if *key == key_b
        ));
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close2,
                close2.payload.clone(),
                close2.provenance(),
                Duration::from_millis(6_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a2.clone(), key_b.clone()] }
        );
        assert_eq!(state.hold_dep_count, 0);

        // Re-arming directly from Fired with retrigger=true also replaces prior ownership.
        let rem1b = arm_and_fire_a(&pipeline, &mut state, &open1, 10_000);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem1b,
                &mut state,
                &open1,
                open1.payload.clone(),
                open1.provenance(),
                Duration::from_millis(11_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));
        state.mark_hold_fired(&pb, "kitchen");
        let rem2b = arm_and_fire_a(&pipeline, &mut state, &open2, 14_000);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem2b,
                &mut state,
                &open2,
                open2.payload.clone(),
                open2.provenance(),
                Duration::from_millis(15_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { .. }
        ));
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close1,
                close1.payload.clone(),
                close1.provenance(),
                Duration::from_millis(15_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a1.clone()] }
        );
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close2,
                close2.payload.clone(),
                close2.provenance(),
                Duration::from_millis(16_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a2.clone(), key_b.clone()] }
        );

        // A -> B(retrigger: true) -> C: closing Door 1 still cancels C spawned by B's first
        // generation without cancelling B's second generation armed by Door 2.
        let chained = TransformSpec::Pipeline {
            steps: vec![open_hold(1_000, false), room_hold(2_000, true), room_hold(7_000, false)],
        };
        let key_c = DeferredKey::Hold(StepPath::root().child(2), "kitchen".to_string());
        let mut cstate = FlowRuntimeState::new();
        let crem1 = arm_and_fire_a(&chained, &mut cstate, &open1, 0);
        let (cpb, rem_b1) = match apply_continuation_at_elapsed(
            &crem1,
            &mut cstate,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(1_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, remaining_steps, .. } => {
                (step_path, remaining_steps)
            }
            other => panic!("expected HoldArmed B1, got {other:?}"),
        };
        cstate.reset_hold_idle(&cpb, "kitchen");
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_b1,
                &mut cstate,
                &open1,
                open1.payload.clone(),
                open1.provenance(),
                Duration::from_millis(3_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { ref key, .. } if *key == key_c
        ));
        let crem2 = arm_and_fire_a(&chained, &mut cstate, &open2, 4_000);
        assert!(matches!(
            apply_continuation_at_elapsed(
                &crem2,
                &mut cstate,
                &open2,
                open2.payload.clone(),
                open2.provenance(),
                Duration::from_millis(5_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { ref key, .. } if *key == key_b
        ));
        assert_eq!(
            apply_transform_at_elapsed(
                &chained,
                &mut cstate,
                &close1,
                close1.payload.clone(),
                close1.provenance(),
                Duration::from_millis(5_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a1, key_c] }
        );
        assert!(matches!(
            apply_continuation_at_elapsed(
                &crem2,
                &mut cstate,
                &open2,
                open2.payload.clone(),
                open2.provenance(),
                Duration::from_millis(6_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldRefreshed { ref key, .. } if *key == key_b
        ));
        assert_eq!(
            apply_transform_at_elapsed(
                &chained,
                &mut cstate,
                &close2,
                close2.payload.clone(),
                close2.provenance(),
                Duration::from_millis(6_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a2, key_b] }
        );
        assert_eq!(cstate.hold_dep_count, 0);
    }

    #[test]
    fn shared_hold_preserves_65_cancel_parents_and_fails_closed_on_overflow() {
        let fact = |thing_id, payload| {
            Event::fact(
                thing_id,
                Path::new("/sensors/door").unwrap(),
                SchemaName::parse("contact@1").unwrap(),
                payload,
                PrincipalId::root(),
                Origin::Adapter,
            )
        };
        let pipeline = TransformSpec::Pipeline {
            steps: vec![
                open_hold(1_000, false),
                TransformSpec::Hold {
                    predicate: Box::new(FilterPredicate::FieldEquals {
                        pointer: "open".to_string(),
                        value: json!(true),
                    }),
                    duration_ms: 10_000,
                    key_pointer: Some("room".to_string()),
                    retrigger: false,
                },
            ],
        };
        let key_b = DeferredKey::Hold(StepPath::root().child(1), "kitchen".to_string());

        let fan_in = |st: &mut FlowRuntimeState, doors: &[ThingId], base_ms: u64| {
            for (idx, &door) in doors.iter().enumerate() {
                let t = base_ms + idx as u64 * 10;
                let open = fact(door, json!({ "open": true, "room": "kitchen" }));
                let (pa, ga, rem) = match apply_transform_at_elapsed(
                    &pipeline,
                    st,
                    &open,
                    open.payload.clone(),
                    open.provenance(),
                    Duration::from_millis(t),
                    &HomeZone::System,
                ) {
                    TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                        (step_path, group_key, remaining_steps)
                    }
                    other => panic!("expected HoldArmed A for door {idx}, got {other:?}"),
                };
                st.mark_hold_fired(&pa, &ga);
                let out = apply_continuation_at_elapsed(
                    &rem,
                    st,
                    &open,
                    open.payload.clone(),
                    open.provenance(),
                    Duration::from_millis(t + 1_000),
                    &HomeZone::System,
                );
                if idx == 0 {
                    assert!(matches!(out, TransformOutcome::HoldArmed { ref key, .. } if *key == key_b));
                } else {
                    assert!(matches!(out, TransformOutcome::HoldRefreshed { ref key, .. } if *key == key_b));
                }
            }
        };

        // 65 distinct upstream keys all remain exact cancellation parents below MAX_STATE_KEYS.
        let doors: Vec<ThingId> = (0..65).map(|_| ThingId::mint()).collect();
        let mut state = FlowRuntimeState::new();
        fan_in(&mut state, &doors, 0);
        assert_eq!(state.hold_dep_count, 65);

        let outsider = ThingId::mint();
        let outsider_close = fact(outsider, json!({ "open": false }));
        let key_outsider = DeferredKey::Hold(StepPath::root().child(0), outsider.to_string());
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &outsider_close,
                outsider_close.payload.clone(),
                outsider_close.provenance(),
                Duration::from_millis(2_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_outsider.clone()] }
        );

        let first_close = fact(doors[0], json!({ "open": false }));
        let key_first = DeferredKey::Hold(StepPath::root().child(0), doors[0].to_string());
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &first_close,
                first_close.payload.clone(),
                first_close.provenance(),
                Duration::from_millis(2_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_first, key_b.clone()] }
        );
        assert_eq!(state.hold_dep_count, 0);

        // Exceeding the flow's dependency budget fails closed instead of evicting the first parent.
        let mut bounded = FlowRuntimeState::with_capacity(8);
        let overflow_doors: Vec<ThingId> = (0..9).map(|_| ThingId::mint()).collect();
        fan_in(&mut bounded, &overflow_doors, 0);
        assert_eq!(bounded.hold_dep_count, 0);
        let ov_first_close = fact(overflow_doors[0], json!({ "open": false }));
        let key_ov_first =
            DeferredKey::Hold(StepPath::root().child(0), overflow_doors[0].to_string());
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut bounded,
                &ov_first_close,
                ov_first_close.payload.clone(),
                ov_first_close.provenance(),
                Duration::from_millis(2_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_ov_first, key_b.clone()] }
        );

        // A subsequent generation starts fresh as exact rather than staying overflowed.
        let fresh = [ThingId::mint()];
        fan_in(&mut bounded, &fresh, 5_000);
        assert_eq!(bounded.hold_dep_count, 1);
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut bounded,
                &outsider_close,
                outsider_close.payload.clone(),
                outsider_close.provenance(),
                Duration::from_millis(7_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_outsider] }
        );
    }

    #[test]
    fn retriggering_hold_preserves_ancestry_for_trailing_debounce_and_chains() {
        let fact = |thing_id, payload| {
            Event::fact(
                thing_id,
                Path::new("/sensors/door").unwrap(),
                SchemaName::parse("contact@1").unwrap(),
                payload,
                PrincipalId::root(),
                Origin::Adapter,
            )
        };
        let room_hold = |duration_ms, retrigger| TransformSpec::Hold {
            predicate: Box::new(FilterPredicate::FieldEquals {
                pointer: "open".to_string(),
                value: json!(true),
            }),
            duration_ms,
            key_pointer: Some("room".to_string()),
            retrigger,
        };
        let door_debounce = |window_ms| TransformSpec::Debounce {
            window_ms,
            key_pointer: None,
            mode: DebounceMode::Trailing,
        };
        let pipeline = TransformSpec::Pipeline {
            steps: vec![open_hold(1_000, false), room_hold(2_000, true), door_debounce(3_000)],
        };
        let door1 = ThingId::mint();
        let door2 = ThingId::mint();
        let open1 = fact(door1, json!({ "open": true, "room": "kitchen" }));
        let open2 = fact(door2, json!({ "open": true, "room": "kitchen" }));
        let close1 = fact(door1, json!({ "open": false }));
        let close2 = fact(door2, json!({ "open": false }));
        let key_a1 = DeferredKey::Hold(StepPath::root().child(0), door1.to_string());
        let key_a2 = DeferredKey::Hold(StepPath::root().child(0), door2.to_string());
        let key_b = DeferredKey::Hold(StepPath::root().child(1), "kitchen".to_string());
        let key_d1 = DeferredKey::Debounce(StepPath::root().child(2), door1.to_string());
        let key_d2 = DeferredKey::Debounce(StepPath::root().child(2), door2.to_string());

        let arm_and_fire_a = |spec: &TransformSpec,
                              st: &mut FlowRuntimeState,
                              ev: &Event,
                              open_ms: u64|
         -> Vec<ContinuationStep> {
            let (pa, ga, rem) = match apply_transform_at_elapsed(
                spec,
                st,
                ev,
                ev.payload.clone(),
                ev.provenance(),
                Duration::from_millis(open_ms),
                &HomeZone::System,
            ) {
                TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                    (step_path, group_key, remaining_steps)
                }
                other => panic!("expected HoldArmed A, got {other:?}"),
            };
            st.mark_hold_fired(&pa, &ga);
            rem
        };

        // Door 1 opens at 0, arms B at 1s, B fires at 3s scheduling D1 for 6s.
        let mut state = FlowRuntimeState::new();
        let rem_a1 = arm_and_fire_a(&pipeline, &mut state, &open1, 0);
        let (pb, rem_b1) = match apply_continuation_at_elapsed(
            &rem_a1,
            &mut state,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(1_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { key, step_path, remaining_steps, .. } if key == key_b => {
                (step_path, remaining_steps)
            }
            other => panic!("expected HoldArmed B1, got {other:?}"),
        };
        state.reset_hold_idle(&pb, "kitchen");
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_b1,
                &mut state,
                &open1,
                open1.payload.clone(),
                open1.provenance(),
                Duration::from_millis(3_000),
                &HomeZone::System,
            ),
            TransformOutcome::Deferred { ref key, delay_ms: 3_000, .. } if *key == key_d1
        ));
        assert_eq!(state.hold_dep_count, 0);
        assert_eq!(state.debounce_dep_count, 2);

        // Door 2 opens at 4s, rearming B at 5s (due at 7s).
        let rem_a2 = arm_and_fire_a(&pipeline, &mut state, &open2, 4_000);
        let rem_b2 = match apply_continuation_at_elapsed(
            &rem_a2,
            &mut state,
            &open2,
            open2.payload.clone(),
            open2.provenance(),
            Duration::from_millis(5_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { key, remaining_steps, .. } if key == key_b => {
                remaining_steps
            }
            other => panic!("expected HoldArmed B2, got {other:?}"),
        };
        assert_eq!(state.hold_dep_count, 1);

        // Door 1 closes at 5.5s: cancels D1 while leaving Door 2's B armed.
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close1,
                close1.payload.clone(),
                close1.provenance(),
                Duration::from_millis(5_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a1.clone(), key_d1.clone()] }
        );
        assert_eq!(state.debounce_dep_count, 0);
        assert_eq!(state.hold_dep_count, 1);

        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_a2,
                &mut state,
                &open2,
                open2.payload.clone(),
                open2.provenance(),
                Duration::from_millis(6_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldRefreshed { ref key, .. } if *key == key_b
        ));

        // Door 2's B fires at 7s, scheduling D2 for 10s.
        state.reset_hold_idle(&pb, "kitchen");
        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_b2,
                &mut state,
                &open2,
                open2.payload.clone(),
                open2.provenance(),
                Duration::from_millis(7_000),
                &HomeZone::System,
            ),
            TransformOutcome::Deferred { ref key, delay_ms: 3_000, .. } if *key == key_d2
        ));
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close2,
                close2.payload.clone(),
                close2.provenance(),
                Duration::from_millis(8_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a2.clone(), key_d2.clone()] }
        );
        assert_eq!(state.hold_dep_count, 0);
        assert_eq!(state.debounce_dep_count, 0);

        // A -> B(retrigger: true) -> D -> C: ancestry survives through D's continuation even when
        // B is rearmed before D fires and arms C.
        let chained = TransformSpec::Pipeline {
            steps: vec![
                open_hold(1_000, false),
                room_hold(2_000, true),
                door_debounce(3_000),
                open_hold(5_000, false),
            ],
        };
        let key_c1 = DeferredKey::Hold(StepPath::root().child(3), door1.to_string());
        let mut cstate = FlowRuntimeState::new();
        let crem_a1 = arm_and_fire_a(&chained, &mut cstate, &open1, 0);
        let (cpb, crem_b1) = match apply_continuation_at_elapsed(
            &crem_a1,
            &mut cstate,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(1_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, remaining_steps, .. } => {
                (step_path, remaining_steps)
            }
            other => panic!("expected HoldArmed B1, got {other:?}"),
        };
        cstate.reset_hold_idle(&cpb, "kitchen");
        let crem_d1 = match apply_continuation_at_elapsed(
            &crem_b1,
            &mut cstate,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(3_000),
            &HomeZone::System,
        ) {
            TransformOutcome::Deferred { key, remaining_steps, .. } if key == key_d1 => {
                remaining_steps
            }
            other => panic!("expected Deferred D1, got {other:?}"),
        };
        let crem_a2 = arm_and_fire_a(&chained, &mut cstate, &open2, 4_000);
        let crem_b2 = match apply_continuation_at_elapsed(
            &crem_a2,
            &mut cstate,
            &open2,
            open2.payload.clone(),
            open2.provenance(),
            Duration::from_millis(5_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { key, remaining_steps, .. } if key == key_b => {
                remaining_steps
            }
            other => panic!("expected HoldArmed B2, got {other:?}"),
        };
        assert!(matches!(
            apply_continuation_at_elapsed(
                &crem_d1,
                &mut cstate,
                &open1,
                open1.payload.clone(),
                open1.provenance(),
                Duration::from_millis(6_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldArmed { ref key, .. } if *key == key_c1
        ));
        assert_eq!(
            apply_transform_at_elapsed(
                &chained,
                &mut cstate,
                &close1,
                close1.payload.clone(),
                close1.provenance(),
                Duration::from_millis(6_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a1.clone(), key_d1.clone(), key_c1] }
        );
        assert_eq!(cstate.debounce_dep_count, 0);
        assert_eq!(cstate.hold_dep_count, 1);
        cstate.reset_hold_idle(&cpb, "kitchen");
        assert!(matches!(
            apply_continuation_at_elapsed(
                &crem_b2,
                &mut cstate,
                &open2,
                open2.payload.clone(),
                open2.provenance(),
                Duration::from_millis(7_000),
                &HomeZone::System,
            ),
            TransformOutcome::Deferred { ref key, .. } if *key == key_d2
        ));

        // Exceeding the debounce dependency budget fails closed without exceeding capacity.
        let mut bounded = FlowRuntimeState::with_capacity(2);
        for (ev, open_ms, expected_d) in [(&open1, 0, &key_d1), (&open2, 4_000, &key_d2)] {
            let ra = arm_and_fire_a(&pipeline, &mut bounded, ev, open_ms);
            let (bpath, rb) = match apply_continuation_at_elapsed(
                &ra,
                &mut bounded,
                ev,
                ev.payload.clone(),
                ev.provenance(),
                Duration::from_millis(open_ms + 1_000),
                &HomeZone::System,
            ) {
                TransformOutcome::HoldArmed { step_path, remaining_steps, .. } => {
                    (step_path, remaining_steps)
                }
                other => panic!("expected HoldArmed B, got {other:?}"),
            };
            bounded.reset_hold_idle(&bpath, "kitchen");
            assert!(matches!(
                apply_continuation_at_elapsed(
                    &rb,
                    &mut bounded,
                    ev,
                    ev.payload.clone(),
                    ev.provenance(),
                    Duration::from_millis(open_ms + 3_000),
                    &HomeZone::System,
                ),
                TransformOutcome::Deferred { ref key, .. } if key == expected_d
            ));
        }
        assert_eq!(bounded.debounce_dep_count, 2);
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut bounded,
                &close2,
                close2.payload.clone(),
                close2.provenance(),
                Duration::from_millis(7_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a2, key_d2] }
        );
        assert_eq!(bounded.debounce_dep_count, 2);
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut bounded,
                &close1,
                close1.payload.clone(),
                close1.provenance(),
                Duration::from_millis(8_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a1.clone(), key_d1.clone()] }
        );
        assert_eq!(bounded.debounce_dep_count, 0);
        assert_eq!(bounded.hold_dep_count, 0);

        // A single debounce whose own ancestry exceeds capacity also overflows fail-closed.
        let mut tiny = FlowRuntimeState::with_capacity(1);
        let tra = arm_and_fire_a(&pipeline, &mut tiny, &open1, 0);
        let (tpb, trb) = match apply_continuation_at_elapsed(
            &tra,
            &mut tiny,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(1_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, remaining_steps, .. } => {
                (step_path, remaining_steps)
            }
            other => panic!("expected HoldArmed B, got {other:?}"),
        };
        tiny.reset_hold_idle(&tpb, "kitchen");
        assert!(matches!(
            apply_continuation_at_elapsed(
                &trb,
                &mut tiny,
                &open1,
                open1.payload.clone(),
                open1.provenance(),
                Duration::from_millis(3_000),
                &HomeZone::System,
            ),
            TransformOutcome::Deferred { ref key, .. } if *key == key_d1
        ));
        assert_eq!(tiny.debounce_dep_count, 0);
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut tiny,
                &close1,
                close1.payload.clone(),
                close1.provenance(),
                Duration::from_millis(4_000),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a1, key_d1] }
        );
    }

    #[test]
    fn releasing_completed_debounce_frees_budget_without_dropping_continuation_ancestry() {
        let fact = |thing_id, payload| {
            Event::fact(
                thing_id,
                Path::new("/sensors/door").unwrap(),
                SchemaName::parse("contact@1").unwrap(),
                payload,
                PrincipalId::root(),
                Origin::Adapter,
            )
        };
        let pipeline = TransformSpec::Pipeline {
            steps: vec![
                open_hold(1_000, false),
                TransformSpec::Hold {
                    predicate: Box::new(FilterPredicate::FieldEquals {
                        pointer: "open".to_string(),
                        value: json!(true),
                    }),
                    duration_ms: 2_000,
                    key_pointer: Some("room".to_string()),
                    retrigger: true,
                },
                TransformSpec::Debounce {
                    window_ms: 3_000,
                    key_pointer: None,
                    mode: DebounceMode::Trailing,
                },
                TransformSpec::Debounce {
                    window_ms: 1_000,
                    key_pointer: None,
                    mode: DebounceMode::Trailing,
                },
            ],
        };
        let door1 = ThingId::mint();
        let door2 = ThingId::mint();
        let open1 = fact(door1, json!({ "open": true, "room": "kitchen" }));
        let close1 = fact(door1, json!({ "open": false }));
        let close2 = fact(door2, json!({ "open": false }));
        let key_a1 = DeferredKey::Hold(StepPath::root().child(0), door1.to_string());
        let key_a2 = DeferredKey::Hold(StepPath::root().child(0), door2.to_string());
        let path_d1 = StepPath::root().child(2);
        let key_d1 = DeferredKey::Debounce(path_d1.clone(), door1.to_string());
        let key_d2 = DeferredKey::Debounce(StepPath::root().child(3), door1.to_string());

        let mut state = FlowRuntimeState::with_capacity(3);
        let (pa, ga, rem_a) = match apply_transform_at_elapsed(
            &pipeline,
            &mut state,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(0),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, group_key, remaining_steps, .. } => {
                (step_path, group_key, remaining_steps)
            }
            other => panic!("expected HoldArmed A1, got {other:?}"),
        };
        state.mark_hold_fired(&pa, &ga);
        let (pb, rem_b) = match apply_continuation_at_elapsed(
            &rem_a,
            &mut state,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(1_000),
            &HomeZone::System,
        ) {
            TransformOutcome::HoldArmed { step_path, remaining_steps, .. } => {
                (step_path, remaining_steps)
            }
            other => panic!("expected HoldArmed B, got {other:?}"),
        };
        state.reset_hold_idle(&pb, "kitchen");
        let rem_d1 = match apply_continuation_at_elapsed(
            &rem_b,
            &mut state,
            &open1,
            open1.payload.clone(),
            open1.provenance(),
            Duration::from_millis(3_000),
            &HomeZone::System,
        ) {
            TransformOutcome::Deferred { key, remaining_steps, .. } if key == key_d1 => {
                remaining_steps
            }
            other => panic!("expected Deferred D1, got {other:?}"),
        };
        assert_eq!(state.debounce_dep_count, 2);

        // Releasing D1 when it fires returns its 2 slots before D2 is recorded, so D2 stays exact
        // (2 <= 3) and still inherits A1/B1 ancestry from `rem_d1`.
        state.release_debounce(&path_d1, &door1.to_string());
        assert_eq!(state.debounce_dep_count, 0);
        // Releasing an already-released key is an idempotent no-op.
        state.release_debounce(&path_d1, &door1.to_string());
        assert_eq!(state.debounce_dep_count, 0);

        assert!(matches!(
            apply_continuation_at_elapsed(
                &rem_d1,
                &mut state,
                &open1,
                open1.payload.clone(),
                open1.provenance(),
                Duration::from_millis(6_000),
                &HomeZone::System,
            ),
            TransformOutcome::Deferred { ref key, .. } if *key == key_d2
        ));
        assert_eq!(state.debounce_dep_count, 2);

        // Unrelated Door 2 close must not cancel D2 (proves D2 did not overflow to path-only).
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close2,
                close2.payload.clone(),
                close2.provenance(),
                Duration::from_millis(6_200),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a2] }
        );
        assert_eq!(state.debounce_dep_count, 2);

        // Door 1 close still cancels D2 via the propagated ancestry.
        assert_eq!(
            apply_transform_at_elapsed(
                &pipeline,
                &mut state,
                &close1,
                close1.payload.clone(),
                close1.provenance(),
                Duration::from_millis(6_500),
                &HomeZone::System,
            ),
            TransformOutcome::HoldCancelled { keys: vec![key_a1, key_d2] }
        );
        assert_eq!(state.debounce_dep_count, 0);
    }
}
