# 0026: Keep the Blood hub in `blood/` alongside Rust until cutover

- **Status:** Accepted
- **Date:** 2026-12-30

## Context

The Blood implementation of `wrathd`, `wrath`, and `wrath-mcp` previously lived on a
long-running cutover branch that deleted the Rust hub crates. Every change merged to `dev`
conflicted with that branch, and shared JavaScript plugins (`integrations/*/index.js`),
`kit.js`, and the Rune/WASM app (`apps/wrath-ui`) had to be copied across branches by hand.

## Decision

Keep the Blood workspace in `blood/` directly on `dev` alongside the existing Rust workspace
in `crates/`:

- Rust remains the default build, test, Docker image, and release path. Root `.dockerignore`
  excludes `blood/` so the Rust image context is unchanged; `blood/Dockerfile` (with
  `blood/Dockerfile.dockerignore`) builds the Blood image from the repository root.
- `blood/` embeds the single canonical `crates/wrath-plugin-host/src/kit.js` and
  `integrations/*/index.js` via `blood/scripts/gen-bundled-js.sh` instead of keeping
  duplicate copies, and shares `apps/wrath-ui`.
- The Blood compiler version is pinned in `blood/blood-toolchain.txt` (`0.0.28`, SHA-256
  verified in `blood/scripts/install-blood.sh`), and `pkg/{psychoscript,regex,verify}` are
  commit-pinned in `blood/scripts/sync-pkg.sh`.
- Blood CI stays path-filtered and separate so routine Rust changes are not slowed down.
- Once Blood reaches full parity with Rust in shadow operation, cutting over becomes a small
  change to the release and Docker entry points followed by removing the retired Rust crates.

## Consequences

- Eliminates recurring merge conflicts with `dev` and keeps JS plugins and the UI on one
  source of truth.
- Allows fixes and parity work to land in small, reviewable pull requests (including paired
  Rust and Blood updates).
- Two hub implementations remain in the repository until cutover; `blood/` adds source weight
  and requires ongoing parity tracking against `crates/`.