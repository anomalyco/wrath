//! Pure mount-state FSM for [`KernelPathState`].
//!
//! Claims belong to one launch of the exact owner. Only retirement includes children.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::CoreError;
use crate::grant::PrincipalId;
use crate::path::{KnownThing, Path, PathGlob, ReplacementResult, ThingId, ThingRecord};
use crate::schema::SchemaName;

use super::{principal_is_or_descends_from, PathLookup};

type UnmountedBatch = Vec<(ThingId, Vec<Path>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Claim {
    Claimed,
    Unclaimed,
}

/// Non-empty set of live mounts for one currently mounted Thing.
///
/// Invariants:
/// - `aliases` preserves insertion order, has no duplicates, and never contains `primary`.
/// - `timestamps` has the exact key set `{primary} ∪ aliases`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountSet {
    primary: Path,
    aliases: Vec<Path>,
    timestamps: BTreeMap<Path, DateTime<Utc>>,
}

enum RemoveOutcome {
    AliasRemoved(MountSet),
    PrimaryPromoted {
        mounts: MountSet,
        new_primary: Path,
    },
    LastRemoved {
        last_primary: Path,
    },
}

impl MountSet {
    fn single(primary: Path, at: DateTime<Utc>) -> Self {
        let mut timestamps = BTreeMap::new();
        timestamps.insert(primary.clone(), at);
        Self {
            primary,
            aliases: Vec::new(),
            timestamps,
        }
    }

    fn all_paths(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(&self.primary).chain(self.aliases.iter())
    }

    fn sorted_paths(&self) -> Vec<Path> {
        self.timestamps.keys().cloned().collect()
    }

    fn add_alias(&mut self, alias: Path, at: DateTime<Utc>) {
        debug_assert_ne!(alias, self.primary);
        debug_assert!(!self.aliases.contains(&alias));
        self.timestamps.insert(alias.clone(), at);
        self.aliases.push(alias);
    }

    fn rename(&mut self, from: &Path, to: Path, at: DateTime<Utc>) {
        debug_assert_ne!(from, &to);
        debug_assert!(!self.timestamps.contains_key(&to));
        let removed = self.timestamps.remove(from);
        debug_assert!(removed.is_some());
        if &self.primary == from {
            self.primary = to.clone();
        } else {
            let pos = self.aliases.iter().position(|alias| alias == from);
            debug_assert!(pos.is_some());
            if let Some(pos) = pos {
                self.aliases.remove(pos);
                self.aliases.push(to.clone());
            }
        }
        self.timestamps.insert(to, at);
    }

    /// Removes `path`, promoting the earliest-inserted alias when the primary path is removed.
    fn remove(mut self, path: &Path) -> RemoveOutcome {
        let removed = self.timestamps.remove(path);
        debug_assert!(removed.is_some());
        if &self.primary == path {
            if self.aliases.is_empty() {
                RemoveOutcome::LastRemoved {
                    last_primary: self.primary,
                }
            } else {
                let new_primary = self.aliases.remove(0);
                self.primary = new_primary.clone();
                RemoveOutcome::PrimaryPromoted {
                    mounts: self,
                    new_primary,
                }
            }
        } else {
            let pos = self.aliases.iter().position(|alias| alias == path);
            debug_assert!(pos.is_some());
            if let Some(pos) = pos {
                self.aliases.remove(pos);
            }
            RemoveOutcome::AliasRemoved(self)
        }
    }

    fn rebind_all(self, now: DateTime<Utc>) -> (Self, Vec<Path>) {
        let rebound_paths: Vec<Path> = self.all_paths().cloned().collect();
        let timestamps = rebound_paths
            .iter()
            .map(|path| (path.clone(), now))
            .collect();
        let rebound = Self {
            primary: self.primary,
            aliases: self.aliases,
            timestamps,
        };
        (rebound, rebound_paths)
    }
}

/// Closed lifecycle of a registered Thing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MountLifecycle {
    Mounted {
        mounts: MountSet,
        claim: Claim,
    },
    /// No active paths, no timestamps, and no claim; cannot be aliased or rebound.
    Unmounted {
        last_primary: Path,
    },
}

impl MountLifecycle {
    fn mounted(&self) -> Option<(&MountSet, Claim)> {
        match self {
            Self::Mounted { mounts, claim } => Some((mounts, *claim)),
            Self::Unmounted { last_primary: _ } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ThingEntry {
    thing_id: ThingId,
    schemas_emitted: Vec<SchemaName>,
    schemas_accepted: Vec<SchemaName>,
    owner: Option<PrincipalId>,
    created_at: DateTime<Utc>,
    lifecycle: MountLifecycle,
}

impl ThingEntry {
    fn primary_path(&self) -> &Path {
        match &self.lifecycle {
            MountLifecycle::Mounted { mounts, claim: _ } => &mounts.primary,
            MountLifecycle::Unmounted { last_primary } => last_primary,
        }
    }

    fn to_record(&self) -> ThingRecord {
        let (primary_path, aliases, mount_timestamps) = match &self.lifecycle {
            MountLifecycle::Mounted { mounts, claim: _ } => (
                mounts.primary.clone(),
                mounts.aliases.clone(),
                mounts
                    .timestamps
                    .iter()
                    .map(|(path, at)| (path.as_str().to_string(), *at))
                    .collect(),
            ),
            MountLifecycle::Unmounted { last_primary } => {
                (last_primary.clone(), Vec::new(), BTreeMap::new())
            }
        };
        ThingRecord {
            thing_id: self.thing_id,
            primary_path,
            aliases,
            schemas_emitted: self.schemas_emitted.clone(),
            schemas_accepted: self.schemas_accepted.clone(),
            owner: self.owner.clone(),
            created_at: self.created_at,
            mount_timestamps,
        }
    }
}

struct NewMount {
    primary: Path,
    emitted: Vec<SchemaName>,
    accepted: Vec<SchemaName>,
    owner: Option<PrincipalId>,
    thing_id: ThingId,
    claim: Claim,
    at: DateTime<Utc>,
}

pub(super) enum MountEvent {
    Register {
        primary: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
        owner: Option<PrincipalId>,
        fresh: ThingId,
        now: DateTime<Utc>,
    },
    RestoreUnclaimed {
        primary: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
        owner: PrincipalId,
    },
    RegisterKnown {
        primary: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
        owner: Option<PrincipalId>,
        fresh: ThingId,
        now: DateTime<Utc>,
    },
    MountAlias {
        thing_id: ThingId,
        alias: Path,
        now: DateTime<Utc>,
    },
    Rename {
        from: Path,
        to: Path,
        now: DateTime<Utc>,
    },
    Unmount {
        path: Path,
    },
    ReplaceHardware {
        path: Path,
        new_uuid: Uuid,
        now: DateTime<Utc>,
    },
    ReplaceHardwareSchemas {
        path: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
        new_uuid: Uuid,
        now: DateTime<Utc>,
    },
    ClearClaimsForOwner {
        owner: PrincipalId,
    },
    UnmountUnclaimedOwnedBy {
        owner: PrincipalId,
    },
    UnmountOwnedBy {
        owner: PrincipalId,
    },
}

pub(super) enum MountReply {
    Thing(ThingId),
    Unit,
    Replaced(ReplacementResult),
    Unmounted(UnmountedBatch),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MountEffect {
    EvictRetained(ThingId),
}

/// Pure mount state: immutable `ThingId`s plus mutable path mounts (Invariant 1).
///
/// Ordered maps throughout, so every derived list is deterministic. This is the single
/// implementation of mount mutation; [`crate::path::PathTree`] only adds a guard and the
/// ambient clock/identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelPathState {
    entries: BTreeMap<ThingId, ThingEntry>,
    /// Exact inverse of every `MountLifecycle::Mounted` entry's `MountSet::all_paths()`.
    path_to_id: BTreeMap<Path, ThingId>,
    /// The identity each primary path last had, kept after its mounts go, so the same owner
    /// mounting the same path again gets the same `ThingId` (see [`KnownThing`]).
    known: BTreeMap<Path, KnownThing>,
}

impl KernelPathState {
    /// Creates an empty pure mount state.
    pub fn new() -> Self {
        Self::default()
    }

    fn apply_register(&mut self, mount: NewMount) -> Result<ThingId, CoreError> {
        if self.path_to_id.contains_key(&mount.primary) {
            return Err(CoreError::PathAlreadyMounted(mount.primary.to_string()));
        }
        if self.entries.contains_key(&mount.thing_id) {
            return Err(CoreError::Denied(format!(
                "thing_id {} is already registered",
                mount.thing_id
            )));
        }
        let entry = ThingEntry {
            thing_id: mount.thing_id,
            schemas_emitted: mount.emitted,
            schemas_accepted: mount.accepted,
            owner: mount.owner,
            created_at: mount.at,
            lifecycle: MountLifecycle::Mounted {
                mounts: MountSet::single(mount.primary.clone(), mount.at),
                claim: mount.claim,
            },
        };
        self.path_to_id
            .insert(mount.primary.clone(), mount.thing_id);
        self.known.insert(
            mount.primary,
            KnownThing {
                thing_id: mount.thing_id,
                owner: entry.owner.clone(),
                since: mount.at,
            },
        );
        self.entries.insert(mount.thing_id, entry);
        Ok(mount.thing_id)
    }

    fn unmount_all(&mut self, owned: Vec<ThingId>) -> (UnmountedBatch, Vec<MountEffect>) {
        let mut unmounted = Vec::new();
        let mut effects = Vec::new();
        for thing_id in owned {
            let Some(mut entry) = self.entries.remove(&thing_id) else {
                continue;
            };
            match entry.lifecycle {
                MountLifecycle::Mounted { mounts, claim: _ } => {
                    let paths = mounts.sorted_paths();
                    for path in &paths {
                        self.path_to_id.remove(path);
                    }
                    // Transition straight to Unmounted with the original primary so retirement
                    // never promotes an alias or moves its remembered identity.
                    entry.lifecycle = MountLifecycle::Unmounted {
                        last_primary: mounts.primary,
                    };
                    self.entries.insert(thing_id, entry);
                    unmounted.push((thing_id, paths));
                    effects.push(MountEffect::EvictRetained(thing_id));
                }
                MountLifecycle::Unmounted { last_primary } => {
                    entry.lifecycle = MountLifecycle::Unmounted { last_primary };
                    self.entries.insert(thing_id, entry);
                }
            }
        }
        (unmounted, effects)
    }

    fn apply_replace_hardware(
        &mut self,
        path: Path,
        new_uuid: Uuid,
        now: DateTime<Utc>,
        schemas: Option<(Vec<SchemaName>, Vec<SchemaName>)>,
    ) -> Result<(MountReply, Vec<MountEffect>), CoreError> {
        let previous_id = *self
            .path_to_id
            .get(&path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        let new_id = ThingId {
            id: new_uuid,
            generation: previous_id.generation.saturating_add(1),
        };
        if new_id == previous_id || self.entries.contains_key(&new_id) {
            return Err(CoreError::Denied(format!(
                "replacement identity {new_id} collides with an existing Thing"
            )));
        }
        let mut previous = self
            .entries
            .remove(&previous_id)
            .ok_or_else(|| CoreError::ThingNotFound(previous_id.to_string()))?;
        match previous.lifecycle {
            MountLifecycle::Mounted { mounts, claim } => {
                // Rebind only live paths verified to belong to `previous_id`; never
                // overwrite a path mounted by another Thing.
                let conflict = mounts
                    .all_paths()
                    .find(|p| self.path_to_id.get(*p) != Some(&previous_id))
                    .cloned();
                if let Some(conflict) = conflict {
                    previous.lifecycle = MountLifecycle::Mounted { mounts, claim };
                    self.entries.insert(previous_id, previous);
                    return Err(CoreError::Denied(format!(
                        "cannot rebind '{conflict}': not mounted by {previous_id}"
                    )));
                }
                let last_primary = mounts.primary.clone();
                let (rebound, rebound_paths) = mounts.rebind_all(now);
                for p in &rebound_paths {
                    self.path_to_id.insert(p.clone(), new_id);
                }
                let (schemas_emitted, schemas_accepted, new_claim) = match schemas {
                    Some((emitted, accepted)) => (emitted, accepted, Claim::Claimed),
                    None => (
                        previous.schemas_emitted.clone(),
                        previous.schemas_accepted.clone(),
                        claim,
                    ),
                };
                let new_entry = ThingEntry {
                    thing_id: new_id,
                    schemas_emitted,
                    schemas_accepted,
                    owner: previous.owner.clone(),
                    created_at: now,
                    lifecycle: MountLifecycle::Mounted {
                        mounts: rebound,
                        claim: new_claim,
                    },
                };
                previous.lifecycle = MountLifecycle::Unmounted { last_primary };
                self.entries.insert(previous_id, previous);
                self.entries.insert(new_id, new_entry);

                // New hardware is a new identity for good: a later mount of these paths
                // takes it back, never the replaced one.
                for p in &rebound_paths {
                    if let Some(known) = self.known.get_mut(p) {
                        if known.thing_id == previous_id {
                            known.thing_id = new_id;
                            known.since = now;
                        }
                    }
                }

                Ok((
                    MountReply::Replaced(ReplacementResult {
                        previous_id,
                        new_id,
                        rebound_paths,
                    }),
                    vec![MountEffect::EvictRetained(previous_id)],
                ))
            }
            MountLifecycle::Unmounted { last_primary } => {
                previous.lifecycle = MountLifecycle::Unmounted { last_primary };
                self.entries.insert(previous_id, previous);
                Err(CoreError::ThingNotFound(previous_id.to_string()))
            }
        }
    }

    /// Single pure transition function for every mount-lifecycle mutation.
    pub(super) fn apply(
        &mut self,
        event: MountEvent,
    ) -> Result<(MountReply, Vec<MountEffect>), CoreError> {
        match event {
            MountEvent::Register {
                primary,
                emitted,
                accepted,
                owner,
                fresh,
                now,
            } => {
                let id = self.apply_register(NewMount {
                    primary,
                    emitted,
                    accepted,
                    owner,
                    thing_id: fresh,
                    claim: Claim::Claimed,
                    at: now,
                })?;
                Ok((MountReply::Thing(id), Vec::new()))
            }
            MountEvent::RestoreUnclaimed {
                primary,
                emitted,
                accepted,
                owner,
            } => {
                let known = self
                    .known_identity(&primary, Some(&owner))
                    .cloned()
                    .ok_or_else(|| {
                        CoreError::Denied(format!("no matching identity for '{primary}'"))
                    })?;
                let id = self.apply_register(NewMount {
                    primary,
                    emitted,
                    accepted,
                    owner: Some(owner),
                    thing_id: known.thing_id,
                    claim: Claim::Unclaimed,
                    at: known.since,
                })?;
                Ok((MountReply::Thing(id), Vec::new()))
            }
            MountEvent::RegisterKnown {
                primary,
                emitted,
                accepted,
                owner,
                fresh,
                now,
            } => {
                if let Some(id) = self.resolve(&primary) {
                    let entry = self
                        .entries
                        .get_mut(&id)
                        .filter(|entry| owner.is_some() && entry.owner == owner)
                        .ok_or_else(|| CoreError::PathAlreadyMounted(primary.to_string()))?;
                    return match &mut entry.lifecycle {
                        MountLifecycle::Mounted { mounts, claim } => {
                            if mounts.primary != primary {
                                return Err(CoreError::PathAlreadyMounted(primary.to_string()));
                            }
                            match *claim {
                                Claim::Unclaimed => {
                                    // Claiming a restored Thing adopts this launch's declared schemas.
                                    *claim = Claim::Claimed;
                                    entry.schemas_emitted = emitted;
                                    entry.schemas_accepted = accepted;
                                }
                                Claim::Claimed => {
                                    // Re-registering an already-claimed Thing is additive so a partial
                                    // re-open cannot drop an existing protected schema in place.
                                    for schema in emitted {
                                        if !entry.schemas_emitted.contains(&schema) {
                                            entry.schemas_emitted.push(schema);
                                        }
                                    }
                                    for schema in accepted {
                                        if !entry.schemas_accepted.contains(&schema) {
                                            entry.schemas_accepted.push(schema);
                                        }
                                    }
                                }
                            }
                            Ok((MountReply::Thing(id), Vec::new()))
                        }
                        MountLifecycle::Unmounted { last_primary: _ } => {
                            Err(CoreError::PathAlreadyMounted(primary.to_string()))
                        }
                    };
                }
                let Some(known) = self.known_identity(&primary, owner.as_ref()).cloned() else {
                    let id = self.apply_register(NewMount {
                        primary,
                        emitted,
                        accepted,
                        owner,
                        thing_id: fresh,
                        claim: Claim::Claimed,
                        at: now,
                    })?;
                    return Ok((MountReply::Thing(id), Vec::new()));
                };
                if let Some(existing) = self.entries.get(&known.thing_id) {
                    match &existing.lifecycle {
                        MountLifecycle::Mounted {
                            mounts: _,
                            claim: _,
                        } => {
                            return Err(CoreError::Denied(format!(
                                "thing_id {} is already mounted",
                                known.thing_id
                            )));
                        }
                        MountLifecycle::Unmounted { last_primary: _ } => {}
                    }
                }
                // Never stamp a mount later than it happens, and never earlier than the identity
                // was first seen here: a remembered time from a clock that has since gone back is
                // capped.
                let since = known.since.min(now);
                let entry = ThingEntry {
                    thing_id: known.thing_id,
                    schemas_emitted: emitted,
                    schemas_accepted: accepted,
                    owner,
                    created_at: since,
                    lifecycle: MountLifecycle::Mounted {
                        mounts: MountSet::single(primary.clone(), since),
                        claim: Claim::Claimed,
                    },
                };
                self.path_to_id.insert(primary, known.thing_id);
                // Any earlier entry for this identity is Unmounted (checked above), so replacing
                // it drops nothing still reachable.
                self.entries.insert(known.thing_id, entry);
                Ok((MountReply::Thing(known.thing_id), Vec::new()))
            }
            MountEvent::MountAlias {
                thing_id,
                alias,
                now,
            } => {
                let entry = self
                    .entries
                    .get_mut(&thing_id)
                    .ok_or_else(|| CoreError::ThingNotFound(thing_id.to_string()))?;
                match &mut entry.lifecycle {
                    MountLifecycle::Mounted { mounts, claim: _ } => {
                        if self.path_to_id.contains_key(&alias) {
                            return Err(CoreError::PathAlreadyMounted(alias.to_string()));
                        }
                        mounts.add_alias(alias.clone(), now);
                        self.path_to_id.insert(alias, thing_id);
                        Ok((MountReply::Unit, Vec::new()))
                    }
                    MountLifecycle::Unmounted { last_primary: _ } => {
                        Err(CoreError::ThingNotFound(thing_id.to_string()))
                    }
                }
            }
            MountEvent::Rename { from, to, now } => {
                if self.path_to_id.contains_key(&to) {
                    return Err(CoreError::PathAlreadyMounted(to.to_string()));
                }
                let thing_id = *self
                    .path_to_id
                    .get(&from)
                    .ok_or_else(|| CoreError::PathNotFound(from.to_string()))?;
                let entry = self
                    .entries
                    .get_mut(&thing_id)
                    .ok_or_else(|| CoreError::ThingNotFound(thing_id.to_string()))?;
                match &mut entry.lifecycle {
                    MountLifecycle::Mounted { mounts, claim: _ } => {
                        mounts.rename(&from, to.clone(), now);
                    }
                    MountLifecycle::Unmounted { last_primary: _ } => {
                        return Err(CoreError::PathNotFound(from.to_string()));
                    }
                }
                self.path_to_id.remove(&from);
                self.path_to_id.insert(to.clone(), thing_id);
                // The identity moves with the path: the old path no longer names this Thing.
                if self
                    .known
                    .get(&from)
                    .is_some_and(|known| known.thing_id == thing_id)
                {
                    if let Some(mut known) = self.known.remove(&from) {
                        known.since = now;
                        self.known.insert(to, known);
                    }
                }
                Ok((MountReply::Thing(thing_id), Vec::new()))
            }
            MountEvent::Unmount { path } => {
                let thing_id = *self
                    .path_to_id
                    .get(&path)
                    .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
                let mut entry = self
                    .entries
                    .remove(&thing_id)
                    .ok_or_else(|| CoreError::ThingNotFound(thing_id.to_string()))?;
                match entry.lifecycle {
                    MountLifecycle::Mounted { mounts, claim } => {
                        self.path_to_id.remove(&path);
                        let mut effects = Vec::new();
                        match mounts.remove(&path) {
                            RemoveOutcome::AliasRemoved(mounts) => {
                                entry.lifecycle = MountLifecycle::Mounted { mounts, claim };
                            }
                            RemoveOutcome::PrimaryPromoted {
                                mounts,
                                new_primary,
                            } => {
                                let known = self.known.remove(&path).unwrap_or_else(|| {
                                    KnownThing {
                                        thing_id,
                                        owner: entry.owner.clone(),
                                        since: entry.created_at,
                                    }
                                });
                                self.known.insert(new_primary, known);
                                entry.lifecycle = MountLifecycle::Mounted { mounts, claim };
                            }
                            RemoveOutcome::LastRemoved { last_primary } => {
                                entry.lifecycle = MountLifecycle::Unmounted { last_primary };
                                effects.push(MountEffect::EvictRetained(thing_id));
                            }
                        }
                        self.entries.insert(thing_id, entry);
                        Ok((MountReply::Thing(thing_id), effects))
                    }
                    MountLifecycle::Unmounted { last_primary } => {
                        entry.lifecycle = MountLifecycle::Unmounted { last_primary };
                        self.entries.insert(thing_id, entry);
                        Err(CoreError::PathNotFound(path.to_string()))
                    }
                }
            }
            MountEvent::ReplaceHardware {
                path,
                new_uuid,
                now,
            } => self.apply_replace_hardware(path, new_uuid, now, None),
            MountEvent::ReplaceHardwareSchemas {
                path,
                emitted,
                accepted,
                new_uuid,
                now,
            } => self.apply_replace_hardware(path, new_uuid, now, Some((emitted, accepted))),
            MountEvent::ClearClaimsForOwner { owner } => {
                for entry in self.entries.values_mut() {
                    if entry.owner.as_ref() != Some(&owner) {
                        continue;
                    }
                    match &mut entry.lifecycle {
                        MountLifecycle::Mounted { mounts: _, claim } => {
                            *claim = Claim::Unclaimed;
                        }
                        MountLifecycle::Unmounted { last_primary: _ } => {}
                    }
                }
                Ok((MountReply::Unit, Vec::new()))
            }
            MountEvent::UnmountUnclaimedOwnedBy { owner } => {
                let missing: Vec<ThingId> = self
                    .entries
                    .values()
                    .filter(|entry| {
                        entry.owner.as_ref() == Some(&owner)
                            && entry
                                .lifecycle
                                .mounted()
                                .is_some_and(|(_, claim)| claim == Claim::Unclaimed)
                    })
                    .map(|entry| entry.thing_id)
                    .collect();
                let (unmounted, effects) = self.unmount_all(missing);
                Ok((MountReply::Unmounted(unmounted), effects))
            }
            MountEvent::UnmountOwnedBy { owner } => {
                let owned: Vec<ThingId> = self
                    .entries
                    .values()
                    .filter(|entry| {
                        entry
                            .owner
                            .as_ref()
                            .is_some_and(|recorded| principal_is_or_descends_from(recorded, &owner))
                    })
                    .map(|entry| entry.thing_id)
                    .collect();
                let (unmounted, effects) = self.unmount_all(owned);
                Ok((MountReply::Unmounted(unmounted), effects))
            }
        }
    }

    /// Registers a new Thing at `primary_path` under the explicit `thing_id` and `now`.
    pub fn register(
        &mut self,
        primary_path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
        owner: Option<PrincipalId>,
        thing_id: ThingId,
        now: DateTime<Utc>,
    ) -> Result<ThingId, CoreError> {
        match self
            .apply(MountEvent::Register {
                primary: primary_path,
                emitted: schemas_emitted,
                accepted: schemas_accepted,
                owner,
                fresh: thing_id,
                now,
            })?
            .0
        {
            MountReply::Thing(id) => Ok(id),
            MountReply::Unit | MountReply::Replaced(_) | MountReply::Unmounted(_) => {
                unreachable!("Register replies with MountReply::Thing")
            }
        }
    }

    /// Restores a remembered Thing without giving it a live request handler.
    pub fn restore_owned_unclaimed(
        &mut self,
        path: Path,
        emitted: Vec<SchemaName>,
        accepted: Vec<SchemaName>,
        owner: PrincipalId,
    ) -> Result<ThingId, CoreError> {
        match self
            .apply(MountEvent::RestoreUnclaimed {
                primary: path,
                emitted,
                accepted,
                owner,
            })?
            .0
        {
            MountReply::Thing(id) => Ok(id),
            MountReply::Unit | MountReply::Replaced(_) | MountReply::Unmounted(_) => {
                unreachable!("RestoreUnclaimed replies with MountReply::Thing")
            }
        }
    }

    /// The identity a registration of `primary_path` by `owner` takes back: the one the path
    /// last had under exactly this owner, while that Thing has no mount. `None` means a new
    /// identity is minted.
    pub fn known_identity(
        &self,
        primary_path: &Path,
        owner: Option<&PrincipalId>,
    ) -> Option<&KnownThing> {
        self.known
            .get(primary_path)
            .filter(|known| known.owner.as_ref() == owner && !self.has_mounts(known.thing_id))
    }

    /// Registers a Thing at `primary_path`, taking back the identity the path had under the
    /// same owner ([`Self::known_identity`]) with its first mount time, or `fresh` at `now`
    /// when there is none.
    ///
    /// A Thing that comes back is not newly mounted to grants written after it first
    /// appeared, and grants pinned to it match again. Another owner never inherits an
    /// identity: its registration mints `fresh`, which replaces the remembered one.
    pub fn register_known(
        &mut self,
        primary_path: Path,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
        owner: Option<PrincipalId>,
        fresh: ThingId,
        now: DateTime<Utc>,
    ) -> Result<ThingId, CoreError> {
        match self
            .apply(MountEvent::RegisterKnown {
                primary: primary_path,
                emitted: schemas_emitted,
                accepted: schemas_accepted,
                owner,
                fresh,
                now,
            })?
            .0
        {
            MountReply::Thing(id) => Ok(id),
            MountReply::Unit | MountReply::Replaced(_) | MountReply::Unmounted(_) => {
                unreachable!("RegisterKnown replies with MountReply::Thing")
            }
        }
    }

    /// Remembers `known` for `path`, as the host loaded it from durable storage. Ignored while
    /// `path` is mounted: the live mount is what the path is now.
    pub fn remember(&mut self, path: Path, known: KnownThing) {
        if self.path_to_id.contains_key(&path) {
            return;
        }
        self.known.insert(path, known);
    }

    /// The identity remembered for `path`, mounted or not.
    pub fn known(&self, path: &Path) -> Option<&KnownThing> {
        self.known.get(path)
    }

    /// Every remembered identity, ordered by path.
    pub fn known_identities(&self) -> Vec<(Path, KnownThing)> {
        self.known
            .iter()
            .map(|(path, known)| (path.clone(), known.clone()))
            .collect()
    }

    /// Forgets the identity of every Thing with no mount whose owner is `owner` or one of its
    /// children, so registering those paths again mints new identities and no grant pinned
    /// to the old ones carries over. Returns the forgotten paths, ordered.
    pub fn forget_owned_by(&mut self, owner: &PrincipalId) -> Vec<Path> {
        let forgotten: Vec<Path> = self
            .known
            .iter()
            .filter(|(_, known)| {
                known
                    .owner
                    .as_ref()
                    .is_some_and(|recorded| principal_is_or_descends_from(recorded, owner))
                    && !self.has_mounts(known.thing_id)
            })
            .map(|(path, _)| path.clone())
            .collect();
        for path in &forgotten {
            self.known.remove(path);
        }
        forgotten
    }

    /// Validates whether `owner` may forget the remembered identity of an unmounted `path`.
    /// Returns `Ok(true)` when an owned identity is present and `Ok(false)` when nothing is
    /// remembered at `path`.
    pub(crate) fn can_forget_owned_path(
        &self,
        path: &Path,
        owner: &PrincipalId,
    ) -> Result<bool, CoreError> {
        if self.path_to_id.contains_key(path) {
            return Err(CoreError::Denied(format!(
                "cannot forget identity of mounted path '{path}'"
            )));
        }
        let Some(known) = self.known.get(path) else {
            return Ok(false);
        };
        if known.owner.as_ref() != Some(owner) {
            return Err(CoreError::Denied(format!(
                "'{owner}' does not own the remembered identity at '{path}'"
            )));
        }
        if self.has_mounts(known.thing_id) {
            return Err(CoreError::Denied(format!(
                "cannot forget identity of '{path}' while its Thing is still mounted"
            )));
        }
        Ok(true)
    }

    /// Validates whether `owner` may unmount a mounted `path` and forget any identity remembered
    /// at `path` in one step. Returns `Ok(true)` when `path` is the Thing's primary mount and
    /// `Ok(false)` when it is an alias.
    pub(crate) fn can_evict_mounted_path(
        &self,
        path: &Path,
        owner: &PrincipalId,
    ) -> Result<bool, CoreError> {
        let thing_id = self
            .resolve(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        if self.owner_of(thing_id).as_ref() != Some(owner) {
            return Err(CoreError::Denied(format!(
                "'{owner}' does not own the Thing mounted at '{path}'"
            )));
        }
        let is_primary = self.primary_path_of(thing_id).as_ref() == Some(path);
        let will_be_last = self.paths_for(thing_id).len() == 1;
        if let Some(known) = self.known.get(path) {
            if known.owner.as_ref() != Some(owner) {
                return Err(CoreError::Denied(format!(
                    "'{owner}' does not own the remembered identity at '{path}'"
                )));
            }
            // When a primary mount still has aliases, `unmount` moves `known[path]` to the
            // promoted alias rather than leaving it behind at `path`.
            if !is_primary || will_be_last {
                let still_mounted = if known.thing_id == thing_id {
                    !will_be_last
                } else {
                    self.has_mounts(known.thing_id)
                };
                if still_mounted {
                    return Err(CoreError::Denied(format!(
                        "cannot forget identity of '{path}' while its Thing is still mounted"
                    )));
                }
            }
        }
        Ok(is_primary)
    }

    /// Returns the surviving `ThingRecord` (and promoted identity, when a primary mount hands off
    /// to its first alias) that [`Self::unmount`] produces for `path`, without mutating state.
    pub(crate) fn preview_unmount(&self, path: &Path) -> Option<(ThingRecord, Option<KnownThing>)> {
        let thing_id = self.resolve(path)?;
        let entry = self.entries.get(&thing_id)?;
        let (mounts, claim) = entry.lifecycle.mounted()?;
        let (surviving, promoted_identity) = match mounts.clone().remove(path) {
            RemoveOutcome::AliasRemoved(mounts) => (mounts, None),
            RemoveOutcome::PrimaryPromoted {
                mounts,
                new_primary: _,
            } => {
                let known = self.known.get(path).cloned().unwrap_or_else(|| KnownThing {
                    thing_id,
                    owner: entry.owner.clone(),
                    since: entry.created_at,
                });
                (mounts, Some(known))
            }
            RemoveOutcome::LastRemoved { last_primary: _ } => return None,
        };
        if self.resolve(&surviving.primary) != Some(thing_id) {
            return None;
        }
        let preview = ThingEntry {
            thing_id: entry.thing_id,
            schemas_emitted: entry.schemas_emitted.clone(),
            schemas_accepted: entry.schemas_accepted.clone(),
            owner: entry.owner.clone(),
            created_at: entry.created_at,
            lifecycle: MountLifecycle::Mounted {
                mounts: surviving,
                claim,
            },
        };
        Some((preview.to_record(), promoted_identity))
    }

    /// Forgets the remembered identity of one unmounted `path` owned by exactly `owner`, so a
    /// later registration at `path` mints a fresh identity stamped at that registration time.
    ///
    /// Returns `Ok(true)` if an entry was removed and `Ok(false)` if nothing is remembered at
    /// `path`. Refuses when `path` is mounted, when its remembered Thing still has another mount,
    /// or when another owner (or none) is recorded for it.
    pub fn forget_owned_path(
        &mut self,
        path: &Path,
        owner: &PrincipalId,
    ) -> Result<bool, CoreError> {
        if !self.can_forget_owned_path(path, owner)? {
            return Ok(false);
        }
        self.known.remove(path);
        Ok(true)
    }

    /// Adds an additional alias path pointing to a currently mounted `ThingId`.
    pub fn mount_alias(
        &mut self,
        thing_id: ThingId,
        alias: Path,
        now: DateTime<Utc>,
    ) -> Result<(), CoreError> {
        match self
            .apply(MountEvent::MountAlias {
                thing_id,
                alias,
                now,
            })?
            .0
        {
            MountReply::Unit => Ok(()),
            MountReply::Thing(_) | MountReply::Replaced(_) | MountReply::Unmounted(_) => {
                unreachable!("MountAlias replies with MountReply::Unit")
            }
        }
    }

    /// Moves a mounted path `from` to `to`, keeping the exact same `ThingId`.
    pub fn rename(
        &mut self,
        from: &Path,
        to: Path,
        now: DateTime<Utc>,
    ) -> Result<ThingId, CoreError> {
        match self
            .apply(MountEvent::Rename {
                from: from.clone(),
                to,
                now,
            })?
            .0
        {
            MountReply::Thing(id) => Ok(id),
            MountReply::Unit | MountReply::Replaced(_) | MountReply::Unmounted(_) => {
                unreachable!("Rename replies with MountReply::Thing")
            }
        }
    }

    /// Removes a single path mount. If the primary path is removed and an alias exists, the
    /// first alias becomes primary; if no mounts remain, the Thing stays recorded by
    /// `ThingId` with no active mounts.
    pub fn unmount(&mut self, path: &Path) -> Result<ThingId, CoreError> {
        match self
            .apply(MountEvent::Unmount { path: path.clone() })?
            .0
        {
            MountReply::Thing(id) => Ok(id),
            MountReply::Unit | MountReply::Replaced(_) | MountReply::Unmounted(_) => {
                unreachable!("Unmount replies with MountReply::Thing")
            }
        }
    }

    /// Unmounts `path` only when its Thing's registered owner is exactly `owner`.
    ///
    /// Returns the Thing and whether that was its last mount (its retained state must then
    /// go, Invariant 1). A path on a Thing with another owner, or none, is refused.
    pub fn unmount_owned_path(
        &mut self,
        path: &Path,
        owner: &PrincipalId,
    ) -> Result<(ThingId, bool), CoreError> {
        let thing_id = self
            .resolve(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        if self.owner_of(thing_id).as_ref() != Some(owner) {
            return Err(CoreError::Denied(format!(
                "'{owner}' does not own the Thing mounted at '{path}'"
            )));
        }
        let (reply, effects) = self.apply(MountEvent::Unmount { path: path.clone() })?;
        let id = match reply {
            MountReply::Thing(id) => id,
            MountReply::Unit | MountReply::Replaced(_) | MountReply::Unmounted(_) => {
                unreachable!("Unmount replies with MountReply::Thing")
            }
        };
        Ok((id, effects.contains(&MountEffect::EvictRetained(id))))
    }

    /// Replaces the hardware mounted at `path` only when its Thing's registered owner is
    /// exactly `owner`, under one guard.
    ///
    /// The same rule as [`Self::unmount_owned_path`]: holding a prefix above another
    /// adapter's Thing is not ownership of it. A Thing with another owner, or none, is
    /// refused with `CoreError::Denied` and keeps its identity (ADR 0023).
    pub fn replace_owned_hardware(
        &mut self,
        path: &Path,
        owner: &PrincipalId,
        new_uuid: Uuid,
        now: DateTime<Utc>,
    ) -> Result<ReplacementResult, CoreError> {
        let thing_id = self
            .resolve(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        if self.owner_of(thing_id).as_ref() != Some(owner) {
            return Err(CoreError::Denied(format!(
                "'{owner}' does not own the Thing mounted at '{path}'"
            )));
        }
        self.replace_hardware(path, new_uuid, now)
    }

    /// Replaces the backing hardware at `path` (owned by exactly `owner`) and atomically sets
    /// the replacement Thing's declared schemas and claims the new mount, keeping `path` and any
    /// live aliases bound to the single new `ThingId` without unmounting or promoting an alias.
    pub fn replace_owned_hardware_schemas(
        &mut self,
        path: &Path,
        owner: &PrincipalId,
        schemas_emitted: Vec<SchemaName>,
        schemas_accepted: Vec<SchemaName>,
        new_uuid: Uuid,
        now: DateTime<Utc>,
    ) -> Result<ReplacementResult, CoreError> {
        let thing_id = self
            .resolve(path)
            .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?;
        if self.owner_of(thing_id).as_ref() != Some(owner) {
            return Err(CoreError::Denied(format!(
                "'{owner}' does not own the Thing mounted at '{path}'"
            )));
        }
        match self
            .apply(MountEvent::ReplaceHardwareSchemas {
                path: path.clone(),
                emitted: schemas_emitted,
                accepted: schemas_accepted,
                new_uuid,
                now,
            })?
            .0
        {
            MountReply::Replaced(result) => Ok(result),
            MountReply::Thing(_) | MountReply::Unit | MountReply::Unmounted(_) => {
                unreachable!("ReplaceHardwareSchemas replies with MountReply::Replaced")
            }
        }
    }

    /// Explicitly replaces the backing hardware mounted at `path`.
    ///
    /// `new_uuid` supplies only the fresh identity bits; the generation is derived HERE, under
    /// the same guard that reads the previous identity, so two concurrent replacements can
    /// never install the same generation or move it backwards.
    ///
    /// Rebinds `path` and its live aliases to the new identity; old grants pinned to the
    /// previous identity are never transferred. The replaced Thing transitions to unmounted
    /// with no active mounts, aliases, claim, or per-mount timestamps (Invariant 1, BUG-1).
    pub fn replace_hardware(
        &mut self,
        path: &Path,
        new_uuid: Uuid,
        now: DateTime<Utc>,
    ) -> Result<ReplacementResult, CoreError> {
        match self
            .apply(MountEvent::ReplaceHardware {
                path: path.clone(),
                new_uuid,
                now,
            })?
            .0
        {
            MountReply::Replaced(result) => Ok(result),
            MountReply::Thing(_) | MountReply::Unit | MountReply::Unmounted(_) => {
                unreachable!("ReplaceHardware replies with MountReply::Replaced")
            }
        }
    }

    /// A mounted Thing can take requests only while its owner claims it.
    pub fn is_claimed(&self, id: ThingId) -> bool {
        self.entries
            .get(&id)
            .and_then(|entry| entry.lifecycle.mounted())
            .is_some_and(|(_, claim)| claim == Claim::Claimed)
    }

    /// An owner's stopped launch leaves its devices listed until explicitly retired.
    pub fn clear_claims_for_owner(&mut self, owner: &PrincipalId) {
        match self.apply(MountEvent::ClearClaimsForOwner {
            owner: owner.clone(),
        }) {
            Ok((MountReply::Unit, _)) => {}
            Ok((MountReply::Thing(_) | MountReply::Replaced(_) | MountReply::Unmounted(_), _))
            | Err(_) => unreachable!("ClearClaimsForOwner is infallible and returns Unit"),
        }
    }

    /// Removes only this owner's devices missing from its first full listing.
    pub fn unmount_unclaimed_owned_by(&mut self, owner: &PrincipalId) -> Vec<(ThingId, Vec<Path>)> {
        match self.apply(MountEvent::UnmountUnclaimedOwnedBy {
            owner: owner.clone(),
        }) {
            Ok((MountReply::Unmounted(removed), _)) => removed,
            Ok((MountReply::Thing(_) | MountReply::Unit | MountReply::Replaced(_), _)) | Err(_) => {
                unreachable!("UnmountUnclaimedOwnedBy is infallible and returns Unmounted")
            }
        }
    }

    /// Unmounts every path of every Thing whose registered owner is `owner` or a child
    /// principal derived from it (`<owner>/<child>`), and returns each such Thing with the
    /// paths it lost, ordered by `ThingId`.
    ///
    /// Only mounts go: every record keeps its immutable `ThingId` (Invariant 1), and the
    /// identity stays remembered, so the same owner registering the same path again gets the
    /// same Thing back (its Adapter was stopped and started again). Another owner
    /// never does; [`Self::forget_owned_by`] makes the next registration a new identity.
    /// Things with no mount left are not returned. The caller drops the retained state of
    /// each returned Thing.
    pub fn unmount_owned_by(&mut self, owner: &PrincipalId) -> Vec<(ThingId, Vec<Path>)> {
        match self.apply(MountEvent::UnmountOwnedBy {
            owner: owner.clone(),
        }) {
            Ok((MountReply::Unmounted(removed), _)) => removed,
            Ok((MountReply::Thing(_) | MountReply::Unit | MountReply::Replaced(_), _)) | Err(_) => {
                unreachable!("UnmountOwnedBy is infallible and returns Unmounted")
            }
        }
    }

    /// Resolves a path to its currently mounted `ThingId`.
    pub fn resolve(&self, path: &Path) -> Option<ThingId> {
        self.path_to_id.get(path).copied()
    }

    /// Returns all currently mounted paths (primary + aliases) for `thing_id`, sorted.
    pub fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        self.entries
            .get(&thing_id)
            .and_then(|entry| entry.lifecycle.mounted())
            .map_or_else(Vec::new, |(mounts, _)| mounts.sorted_paths())
    }

    /// Returns the primary path of `thing_id`, or `None` if it is not registered.
    pub fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        self.entries
            .get(&thing_id)
            .map(|entry| entry.primary_path().clone())
    }

    /// Returns the live primary path and its mount timestamp when `thing_id` is currently
    /// mounted, or `None` if it is unknown or unmounted.
    pub(crate) fn mounted_primary(&self, thing_id: ThingId) -> Option<(Path, DateTime<Utc>)> {
        let (mounts, _) = self.entries.get(&thing_id)?.lifecycle.mounted()?;
        let at = *mounts.timestamps.get(&mounts.primary)?;
        Some((mounts.primary.clone(), at))
    }

    /// Returns `true` if `thing_id` currently has at least one mounted path.
    pub fn has_mounts(&self, thing_id: ThingId) -> bool {
        self.entries
            .get(&thing_id)
            .and_then(|entry| entry.lifecycle.mounted())
            .is_some()
    }

    /// Returns the `ThingRecord` for `thing_id`, if registered.
    pub fn get(&self, thing_id: ThingId) -> Option<ThingRecord> {
        self.entries.get(&thing_id).map(ThingEntry::to_record)
    }

    /// Returns the registered owner principal for `thing_id`, if any.
    pub fn owner_of(&self, thing_id: ThingId) -> Option<PrincipalId> {
        self.entries
            .get(&thing_id)
            .and_then(|entry| entry.owner.clone())
    }

    /// Returns the timestamp at which `thing_id` was mounted at `path`, or `None` if unknown
    /// or not currently mounted there (which grant evaluation treats fail-safely as newly
    /// mounted).
    pub fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        self.entries
            .get(&thing_id)?
            .lifecycle
            .mounted()?
            .0
            .timestamps
            .get(path)
            .copied()
    }

    /// Lists all active Thing records that currently have at least one mounted path, ordered
    /// by `ThingId`.
    pub fn list(&self) -> Vec<ThingRecord> {
        self.entries
            .values()
            .filter(|entry| entry.lifecycle.mounted().is_some())
            .map(ThingEntry::to_record)
            .collect()
    }

    /// Returns all `(Path, ThingId)` mounts matching `glob`, ordered by path.
    pub fn match_glob(&self, glob: &PathGlob) -> Vec<(Path, ThingId)> {
        self.path_to_id
            .iter()
            .filter(|(p, _)| glob.matches(p))
            .map(|(p, id)| (p.clone(), *id))
            .collect()
    }

    /// Returns the number of registered Thing records (mounted or not).
    pub fn thing_count(&self) -> usize {
        self.entries.len()
    }
}

impl PathLookup for KernelPathState {
    fn resolve(&self, path: &Path) -> Option<ThingId> {
        KernelPathState::resolve(self, path)
    }
    fn paths_for(&self, thing_id: ThingId) -> Vec<Path> {
        KernelPathState::paths_for(self, thing_id)
    }
    fn primary_path_of(&self, thing_id: ThingId) -> Option<Path> {
        KernelPathState::primary_path_of(self, thing_id)
    }
    fn mounted_at(&self, thing_id: ThingId, path: &Path) -> Option<DateTime<Utc>> {
        KernelPathState::mounted_at(self, thing_id, path)
    }
    fn has_mounts(&self, thing_id: ThingId) -> bool {
        KernelPathState::has_mounts(self, thing_id)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::{Duration, TimeZone};

    use super::*;

    fn p(raw: &str) -> Path {
        Path::new(raw).unwrap()
    }

    fn owner(raw: &str) -> PrincipalId {
        PrincipalId::new(raw).unwrap()
    }

    fn id(n: u128) -> ThingId {
        ThingId {
            id: Uuid::from_u128(n),
            generation: 1,
        }
    }

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().unwrap() + Duration::seconds(secs)
    }

    fn assert_inverse_invariant(state: &KernelPathState) {
        let mut expected = BTreeMap::new();
        for (thing_id, entry) in &state.entries {
            match &entry.lifecycle {
                MountLifecycle::Mounted { mounts, claim: _ } => {
                    assert!(!mounts.aliases.contains(&mounts.primary));
                    let all: BTreeSet<Path> = mounts.all_paths().cloned().collect();
                    assert_eq!(all.len(), 1 + mounts.aliases.len());
                    let stamped: BTreeSet<Path> = mounts.timestamps.keys().cloned().collect();
                    assert_eq!(all, stamped);
                    for path in all {
                        assert_eq!(expected.insert(path, *thing_id), None);
                    }
                }
                MountLifecycle::Unmounted { last_primary: _ } => {}
            }
        }
        assert_eq!(state.path_to_id, expected);
    }

    #[test]
    fn unmounted_thing_cannot_be_aliased_or_hijack_another_owners_path() {
        let mut state = KernelPathState::new();
        let owner_a = owner("/adapters/a");
        let owner_b = owner("/adapters/b");
        let id_a = id(1);
        let id_b = id(2);

        state
            .register(p("/a"), vec![], vec![], Some(owner_a.clone()), id_a, at(0))
            .unwrap();
        let (_, effects) = state.apply(MountEvent::Unmount { path: p("/a") }).unwrap();
        assert_eq!(effects, vec![MountEffect::EvictRetained(id_a)]);
        assert!(!state.has_mounts(id_a));
        assert!(!state.is_claimed(id_a));
        assert_eq!(state.mounted_at(id_a, &p("/a")), None);
        assert!(state.paths_for(id_a).is_empty());
        let snapshot_a = state.get(id_a).unwrap();
        assert_eq!(snapshot_a.primary_path, p("/a"));
        assert!(snapshot_a.aliases.is_empty());
        assert!(snapshot_a.mount_timestamps.is_empty());

        state
            .register(p("/a"), vec![], vec![], Some(owner_b.clone()), id_b, at(1))
            .unwrap();
        state.clear_claims_for_owner(&owner_b);

        assert_eq!(
            state.mount_alias(id_a, p("/b"), at(2)),
            Err(CoreError::ThingNotFound(id_a.to_string()))
        );
        assert_eq!(
            state.mount_alias(id_a, p("/a"), at(2)),
            Err(CoreError::ThingNotFound(id_a.to_string()))
        );
        assert_eq!(
            state.replace_owned_hardware(&p("/b"), &owner_a, Uuid::from_u128(99), at(3)),
            Err(CoreError::PathNotFound("/b".to_string()))
        );
        assert!(matches!(
            state.replace_owned_hardware(&p("/a"), &owner_a, Uuid::from_u128(99), at(3)),
            Err(CoreError::Denied(_))
        ));

        assert_eq!(state.resolve(&p("/a")), Some(id_b));
        assert_eq!(state.resolve(&p("/b")), None);
        assert_eq!(state.owner_of(id_b), Some(owner_b));
        assert_eq!(state.paths_for(id_b), vec![p("/a")]);
        assert_eq!(state.mounted_at(id_b, &p("/a")), Some(at(1)));
        assert!(!state.is_claimed(id_b));
        assert!(state.paths_for(id_a).is_empty());
        assert_inverse_invariant(&state);
    }

    #[test]
    fn replace_hardware_rebinds_live_mounts_preserves_claim_and_blocks_aliasing_old_id() {
        let mut state = KernelPathState::new();
        let owner_a = owner("/adapters/a");
        let id_a = id(1);

        state
            .register(p("/a"), vec![], vec![], Some(owner_a.clone()), id_a, at(0))
            .unwrap();
        state.mount_alias(id_a, p("/b"), at(1)).unwrap();
        state.clear_claims_for_owner(&owner_a);

        let (reply, effects) = state
            .apply(MountEvent::ReplaceHardware {
                path: p("/b"),
                new_uuid: Uuid::from_u128(2),
                now: at(5),
            })
            .unwrap();
        let result = match reply {
            MountReply::Replaced(result) => result,
            MountReply::Thing(_) | MountReply::Unit | MountReply::Unmounted(_) => {
                panic!("expected Replaced reply")
            }
        };
        assert_eq!(result.previous_id, id_a);
        assert_eq!(result.new_id.generation, 2);
        assert_eq!(result.rebound_paths, vec![p("/a"), p("/b")]);
        assert_eq!(effects, vec![MountEffect::EvictRetained(id_a)]);

        assert!(!state.has_mounts(id_a));
        assert_eq!(state.mounted_at(id_a, &p("/a")), None);
        assert_eq!(state.mounted_at(id_a, &p("/b")), None);
        assert_eq!(
            state.mount_alias(id_a, p("/c"), at(6)),
            Err(CoreError::ThingNotFound(id_a.to_string()))
        );

        assert_eq!(state.resolve(&p("/a")), Some(result.new_id));
        assert_eq!(state.resolve(&p("/b")), Some(result.new_id));
        assert_eq!(state.mounted_at(result.new_id, &p("/a")), Some(at(5)));
        assert_eq!(state.mounted_at(result.new_id, &p("/b")), Some(at(5)));
        assert!(!state.is_claimed(result.new_id));
        assert_eq!(
            state.known(&p("/a")).map(|k| (k.thing_id, k.since)),
            Some((result.new_id, at(5)))
        );
        assert_inverse_invariant(&state);
    }

    #[test]
    fn replace_hardware_refuses_to_overwrite_path_owned_by_another_thing() {
        let mut state = KernelPathState::new();
        let id_a = id(1);
        let id_b = id(2);
        state
            .register(p("/a"), vec![], vec![], Some(owner("/adapters/a")), id_a, at(0))
            .unwrap();
        state.mount_alias(id_a, p("/b"), at(1)).unwrap();
        // Simulate a corrupted forward index entry directly inside the module to verify
        // `ReplaceHardware` fails closed before mutating either Thing.
        state.path_to_id.insert(p("/a"), id_b);

        let err = state
            .replace_hardware(&p("/b"), Uuid::from_u128(3), at(2))
            .unwrap_err();
        assert!(matches!(err, CoreError::Denied(_)), "{err:?}");
        assert_eq!(state.resolve(&p("/a")), Some(id_b));
        assert_eq!(state.resolve(&p("/b")), Some(id_a));
        assert!(state.has_mounts(id_a));
        assert_eq!(state.thing_count(), 1);
    }

    #[test]
    fn unmount_promotes_first_alias_and_evicts_only_on_last_mount() {
        let mut state = KernelPathState::new();
        let owner_a = owner("/adapters/a");
        let id_a = id(1);

        state
            .register(p("/a"), vec![], vec![], Some(owner_a.clone()), id_a, at(0))
            .unwrap();
        state.mount_alias(id_a, p("/c"), at(1)).unwrap();
        state.mount_alias(id_a, p("/b"), at(2)).unwrap();
        assert_eq!(state.get(id_a).unwrap().aliases, vec![p("/c"), p("/b")]);

        // Insertion order is preserved: /c was mounted before /b, so /c becomes primary.
        let (_, effects) = state.apply(MountEvent::Unmount { path: p("/a") }).unwrap();
        assert!(effects.is_empty());
        assert_eq!(state.primary_path_of(id_a), Some(p("/c")));
        assert_eq!(state.get(id_a).unwrap().aliases, vec![p("/b")]);
        assert_eq!(state.known(&p("/a")), None);
        assert_eq!(
            state.known(&p("/c")).map(|k| (k.thing_id, k.since)),
            Some((id_a, at(0)))
        );

        let (_, effects) = state.apply(MountEvent::Unmount { path: p("/b") }).unwrap();
        assert!(effects.is_empty());
        assert_eq!(state.paths_for(id_a), vec![p("/c")]);

        let (_, effects) = state.apply(MountEvent::Unmount { path: p("/c") }).unwrap();
        assert_eq!(effects, vec![MountEffect::EvictRetained(id_a)]);
        assert!(!state.has_mounts(id_a));

        // Clearing claims and retiring unclaimed mounts leave an already-unmounted Thing alone.
        state.clear_claims_for_owner(&owner_a);
        assert!(state.unmount_unclaimed_owned_by(&owner_a).is_empty());

        // Re-registering under the same owner restores the identity and allows aliasing again.
        let restored = state
            .register_known(
                p("/c"),
                vec![],
                vec![],
                Some(owner_a.clone()),
                id(9),
                at(10),
            )
            .unwrap();
        assert_eq!(restored, id_a);
        assert!(state.is_claimed(id_a));
        assert_eq!(state.mounted_at(id_a, &p("/c")), Some(at(0)));
        state.mount_alias(id_a, p("/d"), at(11)).unwrap();
        state.mount_alias(id_a, p("/e"), at(12)).unwrap();
        // Renaming an alias removes the old alias and appends its replacement.
        state.rename(&p("/d"), p("/z"), at(13)).unwrap();
        assert_eq!(state.get(id_a).unwrap().aliases, vec![p("/e"), p("/z")]);
        assert_eq!(state.resolve(&p("/d")), None);
        assert_eq!(state.resolve(&p("/z")), Some(id_a));
        assert_eq!(state.mounted_at(id_a, &p("/z")), Some(at(13)));
        assert_inverse_invariant(&state);

        // Unmounting /c promotes the remaining earlier alias /e (not the renamed /z) and moves
        // the remembered identity to /e.
        let (_, effects) = state.apply(MountEvent::Unmount { path: p("/c") }).unwrap();
        assert!(effects.is_empty());
        assert_eq!(state.primary_path_of(id_a), Some(p("/e")));
        assert_eq!(state.get(id_a).unwrap().aliases, vec![p("/z")]);
        assert_eq!(state.resolve(&p("/c")), None);
        assert_eq!(state.known(&p("/c")), None);
        assert_eq!(state.known(&p("/z")), None);
        assert_eq!(
            state.known(&p("/e")),
            Some(&KnownThing {
                thing_id: id_a,
                owner: Some(owner_a),
                since: at(0),
            })
        );
        assert_inverse_invariant(&state);
    }

    #[test]
    fn register_known_adopts_schemas_when_unclaimed_and_merges_when_claimed() {
        let mut state = KernelPathState::new();
        let owner_a = owner("/adapters/a");
        let id_a = id(1);
        let s1 = SchemaName::parse("one@1").unwrap();
        let s2 = SchemaName::parse("two@1").unwrap();
        let s3 = SchemaName::parse("three@1").unwrap();

        state.remember(
            p("/a"),
            KnownThing {
                thing_id: id_a,
                owner: Some(owner_a.clone()),
                since: at(0),
            },
        );
        state
            .restore_owned_unclaimed(p("/a"), vec![s1], vec![], owner_a.clone())
            .unwrap();
        assert!(!state.is_claimed(id_a));

        state
            .register_known(
                p("/a"),
                vec![s2.clone()],
                vec![],
                Some(owner_a.clone()),
                id(2),
                at(1),
            )
            .unwrap();
        assert!(state.is_claimed(id_a));
        assert_eq!(state.get(id_a).unwrap().schemas_emitted, vec![s2.clone()]);

        state
            .register_known(
                p("/a"),
                vec![s2.clone(), s3.clone()],
                vec![],
                Some(owner_a),
                id(3),
                at(2),
            )
            .unwrap();
        assert_eq!(state.get(id_a).unwrap().schemas_emitted, vec![s2, s3]);
        assert_inverse_invariant(&state);
    }
}
