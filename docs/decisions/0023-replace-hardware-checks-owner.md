# 0023: Only a Thing's owner replaces its hardware

Status: proposed, amends [0003, A device keeps its id across restarts](0003-a-device-keeps-its-id.md)

## Problem

`AdapterContext::replace_hardware` mints a new `ThingId` for the device at a path and drops
its retained state. It only checked that the path sits under the Adapter's `owned_prefix`.
`unmount_owned` also checks that the Adapter registered the Thing. An Adapter holding
`/zones` could therefore replace a Thing another Adapter registered at `/zones/child/dev`.
That Adapter's grants pinned to the old id would stop matching, and its retained readings
would vanish, without it doing anything.

## Options

1. **Keep the prefix check alone.** Rotating someone else's identity stays one call away
   for any Adapter with a broad prefix.
2. **Narrow prefixes so they never overlap.** Prefixes are set per integration and per
   host, and nested ones are legitimate. This does not hold.
3. **Check the owner, as unmount does.** Chosen.

## Decision

`replace_hardware` on an `AdapterContext` goes through
`KernelPathState::replace_owned_hardware`. Under the same guard that reads the identity,
it refuses with `CoreError::Denied` unless the Thing's registered owner is exactly the
calling Adapter's principal. A Thing with another owner, or none, keeps its id. The prefix
check stays and runs first.

The host's own `PathTree::replace_hardware` is unchanged. It is not reachable from an
Adapter.

## Consequences

Every Adapter that replaces hardware already does so on a Thing it registered, through its
`ThingHandle` or a path it mounted, so no caller changes. An Adapter that has to take
over a device another Adapter registered needs that owner to unmount it first, or the host.

## Security and safety

A broad prefix no longer lets one Adapter cut another off from its own devices, or clear
the retained state a Critical device's readers rely on. Grants pinned to a Thing still
move only when its owner says the hardware changed.
