# Wrath Rust-vs-Blood Differential E2E Parity Harness

Self-contained, zero-third-party-dependency Python 3.11+ harness that runs the real Rust and Blood `wrathd`, `wrath`, and `wrath-mcp` binaries sequentially against fresh local mock bridges (`mocks.py`) and compares behavior across 17 E2E parity checks (`T01`–`T17`).

## Usage

```bash
python3 tests/e2e_parity/run.py --rust-dir /rust-ref --blood-dir /work/out-linux
```

Optional flags: `--keep-tmp` (retain temp dirs and logs), `--report <path>` (write JSON results), `--hue-port <N>` (default: try `443`, fall back to ephemeral `0`; Blood's Hue adapter currently defaults to `443`), `--lutron-port <N>` (default: `8081`, hardcoded in both daemons), `--startup-timeout <sec>` (default: `20`).

## Requirements & Checks

- Python 3.11+ stdlib only, plus `openssl` CLI (Debian 12 OpenSSL 3 / LibreSSL) for generating test certs.
- Seeds `vault.bin` v2 (`WRATH_VAULT_PASSPHRASE=parity-test-pass`) and an agent token using Rust `wrathd`.
- Covers auth/public routes (`T01`), hub/integrations (`T02`), devices/rooms/offline/empty-occupancy (`T03`), paths/schemas (`T04`, UUIDs checked on all paths, set diff restricted to non-internal paths), SSE retained+live (`T05`), Hue light/room actuation (`T06`), Lutron switch/dimmer actuation (`T07`), room/device CRUD (`T08`), HomeKit pairing (`T09`), Rust→Blood→Rust vault roundtrip (`T10`), CLI & MCP token/budget checks (`T11`), flow toggle + approvals/routines/scenes (`T12`), Insteon PLM poll & actuation over mock PTY (`T13`, Blood-only because neither daemon supports `tcp://` and Rust rejects `/dev/pts/*`), room/rename persistence across `SIGTERM` restart (`T14`), strict Rust→Blood→Rust vault rewrite & record survival (`T15`), Blood `--shadow` write suppression (`T16`), and `state-import.json` scene activation + 2s hold routine (`T17`). Exit code is `0` only if all checks pass and match.