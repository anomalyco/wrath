# 0025: Aliases require an actively mounted Thing

Status: proposed, amends [0003, A device keeps its id across restarts](0003-a-device-keeps-its-id.md) and [0023, Only a Thing's owner replaces its hardware](0023-replace-hardware-checks-owner.md)

## Problem

`KernelPathState` previously tracked a Thing's mounts across separate maps without a single
lifecycle state. Adding an alias did not require the target Thing to be actively mounted,
and bus-level alias authorization released the mount guard before mutating, so a concurrent
rename or primary promotion could change the source path after authorization succeeded. An
alias attached to an unmounted Thing could then let a later hardware replacement affect a
path owned by another Adapter.

## Options

1. **Add an ad-hoc mounted check in `mount_alias` only.** Leaves the separate maps able to
   drift and keeps the check-then-act window between authorization and mutation.
2. **Model each Thing's mount lifecycle as a closed, sealed state and revalidate the
   authorized primary under the mutation guard.** Chosen.

## Decision

`KernelPathState` moves into `kernel/mounts.rs` with a closed, module-private mount
lifecycle state. `mount_alias` succeeds only when the target Thing is actively mounted, and
the bus revalidates the authorized primary path and mount timestamp under the same guard
that performs the mutation. Alias promotion continues to follow insertion order, and
renaming an alias removes the old path and appends the new one, matching prior behavior.
Retained state survives partial unmounts and is evicted only when a Thing's last mount is
removed.

## Consequences

Callers can no longer alias a Thing that has already been unmounted or whose primary path
changed concurrently during authorization; such calls fail cleanly and may be retried
against the current mount. Existing mount, rename, promotion, and hardware-replacement
callers keep the same semantics.

## Security and safety

An Adapter cannot attach an alias to an unmounted Thing or race a concurrent rename or
promotion to bypass owner checks and take over another owner's mounted path.
