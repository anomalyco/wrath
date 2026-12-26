# Working in this repo

`wrathd`, `wrath`, and `wrath-mcp` live in the Blood workspace (`workspace.blood`, `libs/`,
`apps/{wrathd,wrath,wrath_mcp}`), pinned to `blood-toolchain.txt` (`0.0.23`). The desktop,
iOS, and web app (`apps/wrath-ui`) stays in Rust/Rune and depends only on
`crates/wrath-traits` and `crates/wrath-routines`.

Run the mechanical checks before handing work back:
- Hub (Blood): run `scripts/sync-pkg.sh` once to stage `pkg/{psychoscript,regex,verify}`, then `blood check --all-errors`, relevant `blood test` suites, `python3 scripts/gen-bundled-js.py --check`, and `bash scripts/file-size.sh`.
- Shared UI crates & app (Rust): `cargo test --workspace --locked`, and for `apps/wrath-ui`, `cargo clippy --manifest-path apps/wrath-ui/Cargo.toml --all-targets --locked -- -D warnings` and `cargo test --manifest-path apps/wrath-ui/Cargo.toml --locked`.

Rules no check can catch:
1. This repo is public. Never commit private conversations, meeting content, or personal data.
2. Clean room. Never copy code from another project regardless of license.
3. Keep core logic pure and single-owner; keep `unsafe` out of `.blood` (and forbidden in Rust).
4. Changes to `libs/wrath_core/src/{step,grant,delivery,approval}.blood` require an ADR under `docs/decisions/` (or `Decision-Record: none (<reason>)`).
5. When editing `libs/wrath_plugins/kit.js` or `integrations/*/index.js`, run `python3 scripts/gen-bundled-js.py`.