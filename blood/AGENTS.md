# Working in `blood/`

This directory holds the parallel Blood implementation of `wrathd`, `wrath`, and `wrath-mcp`
(`workspace.blood`, `libs/wrath/`, `apps/{wrath,wrath_mcp,wrathd}`), pinned to `blood-toolchain.txt`
(`0.0.30`). The Rust hub in `../crates/` remains the default build and release, and both hubs
share `../integrations/*/index.js`, `../crates/wrath-plugin-host/src/kit.js`, and
`../apps/wrath-ui` (see `../docs/decisions/0026-parallel-blood-workspace.md`).

Run the mechanical checks from `blood/` before handing work back:
- `bash scripts/sync-pkg.sh` (once, to stage gitignored `pkg/{psychoscript,regex,verify}`)
- `bash scripts/gen-bundled-js.sh --check`
- `bash scripts/file-size.sh`
- `./scripts/b check --all-errors` (after `sh scripts/bootstrap.sh`)
- `./scripts/b --frozen lint libs/ apps/`
- `./scripts/b --frozen test <suite>` (or `bash scripts/build-linux-static.sh` for static Linux binaries)

Rules:
1. This repo is public. Never commit private conversations, meeting content, or personal data.
2. Clean room. Never copy code from another project regardless of license.
3. Keep core logic pure and single-owner; keep `unsafe` out of `.blood`.
4. When editing `../crates/wrath-plugin-host/src/kit.js` or `../integrations/*/index.js`, run `bash blood/scripts/gen-bundled-js.sh` to refresh `libs/wrath/hw/wrath_bundled_js.c`.
5. Keep `blood/` free of Python scripts (the `web` stage of `blood/Dockerfile` installs `python3` only for the shared `../apps/wrath-ui/web/build.sh`).