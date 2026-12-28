# 0024: Evicting a retired path removes its saved identity and mount atomically

Status: proposed, amends [0003, A device keeps its id across restarts](0003-a-device-keeps-its-id.md) and [0022, Keep device mounts across restarts](0022-durable-device-mounts-and-claims.md)

## Problem

Under 0003 and 0022, unmounting a Thing keeps its remembered `KnownThing` so the same owner
returning to the same path gets the same `ThingId` and original mount timestamp. An Adapter
with a bounded local tombstone table (such as MQTT discovery) eventually forgets a retired
path. If it drops its local tombstone while the kernel and durable store still remember the
path, a different device later announced at that path inherits the old `ThingId`, pinned
grants, and pre-grant timestamp, including across a restart.

Deleting the saved mount and identity in separate, unacknowledged writes also leaves a gap:
if a write fails, or if the Adapter stops between unmounting and forgetting, a restart can
reconstruct an orphaned mount or the old identity.

## Options

1. **Keep local tombstones forever.** Memory grows without bound under churning discovery
   topics.
2. **Track eviction only in memory with a global flag.** Restart loses the flag, and
   unrelated returning devices lose their saved identity on late rediscovery.
3. **Provide one launch-guarded, acknowledged eviction operation that updates mount and
   identity together.** Chosen.

## Decision

When an owner evicts a retired path, the kernel performs the unmount (including promoting
the next alias when a primary path is evicted) and forgets the evicted path's remembered
identity as a single launch-guarded operation. Journal persistence for that eviction is
acknowledged and, in the SQLite state store, runs inside one transaction covering both
mount changes and identity migration or deletion. If persistence fails, the in-memory
eviction does not commit and the caller retains its tombstone.

## Consequences

Normal unmount and restart behavior from 0003 and 0022 is unchanged, so returning devices
keep their `ThingId`. Only an explicit owner-requested eviction clears a remembered path,
and callers must handle a persistence error by failing closed.

## Security and safety

A replacement device announced at an evicted path cannot inherit the retired device's
`ThingId`, pinned grants, or pre-grant timestamp, even if a disk write fails or the Adapter
stops mid-eviction.
