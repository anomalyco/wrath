# 0024: Replace the Rust hub, CLI, and MCP server with the Blood implementation

Status: accepted

## Problem

Maintaining a 60-crate Rust workspace alongside the Blood rewrite duplicates every
adapter, security fix, and contract check while slowing CI and local iteration.

## Options

1. **Keep both workspaces in parallel.** Doubles maintenance and risks wire/storage drift.
2. **Cut over `wrathd`, `wrath`, and `wrath-mcp` to Blood while keeping `apps/wrath-ui` in Rust.**
   Blood (`0.0.23`) now compiles all three binaries with zero `unsafe` in `.blood`, statically
   linked SQLite/OpenSSL, pure-Blood PsychoScript (zero C JS engine) with canonical `integrations/*/index.js`, and
   drop-in compatibility with existing `wrath.toml`, `state.db`, `recorder.db`, `vault.bin` v2,
   `config/rooms.toml`, and `WRATHBK1` backups (verified 31/31 against the Rust reference and
   running live on real hardware). `apps/wrath-ui` stays on Rune/Rust with only its two pure
   path dependencies (`crates/wrath-traits` without the `schema` feature and `crates/wrath-routines`).

## Decision

Chosen: **Option 2**.

- Remove 58 Rust crates (keeping 2 of 60: `crates/wrath-traits` and `crates/wrath-routines`)
  and `examples/simulated-home`; shrink root `Cargo.toml` to those two shared crates.
- Vendor the Blood workspace (`workspace.blood`, `libs/`, `apps/{wrathd,wrath,wrath_mcp}`)
  pinned to `blood-toolchain.txt` (`0.0.23`, SHA-256 verified in `scripts/install-blood.sh`) plus `pkg/{psychoscript,regex,verify}` (commit-pinned in `scripts/sync-pkg.sh`),
  preserving `libs/wrath_plugins/kit.js` with `scripts/gen-bundled-js.py --check`.
- Update `check-decision-record.sh` to guard `libs/wrath_core/src/{step,grant,delivery,approval}.blood`.
- Existing installs upgrade in place via `deploy/install.sh` or Docker without migration
  scripts and retain instant binary rollback via `/var/backups/wrath/`.

## Cost

- Building the hub now requires Blood `0.0.23` (`clang-16` on Linux; OpenSSL 3 headers/static libs via `scripts/build-macos-static.sh` on macOS).
- `macos-x64` (Intel Mac) hub tarballs are dropped until Blood ships a verified `macos-x64`
  release/cross-compile path (`Wrath.app` is already Apple Silicon only, and Rosetta Macs use
  `macos-arm64`).
- 18 Rust crates are retired without a full Blood replacement in this cutover (11 adapters:
  `config`, `voice`, `camera`, `setup`, `diagnostics`, `scheduler`, `health`, `federation`,
  `room-presence`, `powercalc`, `http` beyond inbound `/v1/webhooks`; 7 infrastructure crates:
  `wrath-relay`, `wrath-matter`, `wrath-zigbee`, `wrath-registry`, `wrath-media-proxy`,
  `wrath-mcp-sim`, `wrath-alloc-counter`). `verify-adapter.yml` runs
  `gen-bundled-js.py --check`, `pl_js_tests.blood`, and `wrathd plugins-spec` until a Blood
  registry tool is added.