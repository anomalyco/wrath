#!/usr/bin/env python3
"""Rust-vs-Blood differential E2E parity harness for Wrath."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import queue
import re
import select
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from mocks import (  # noqa: E402
    DEFAULT_LUTRON_PORT,
    HUE_APP_KEY,
    HUE_GROUPED_LIGHT_ID,
    HUE_LIGHT_LAMP_ID,
    HUE_PATH_HALL,
    HUE_PATH_LAMP,
    HUE_PATH_ROOM_LIVING,
    HUE_PATHS_MAP,
    INSTEON_DIMMER_ADDR,
    INSTEON_DIMMER_ADDR_STR,
    INSTEON_DIMMER_PATH,
    INSTEON_PLM_ADDR_STR,
    LUTRON_PATH_CABINET,
    LUTRON_PATH_GARAGE_OCC,
    LUTRON_PATH_KITCHEN_OCC,
    LUTRON_PATH_SINK,
    LUTRON_SERVER_NAME,
    MockHttpServer,
    MockHueServer,
    MockInsteonPlmPty,
    MockLutronServer,
    MockPlainHttpServer,
    MockSun,
    TestCerts,
    generate_test_certs,
    pick_free_port,
)

ROOT_TOKEN = "wrath_parity_root_token_0123456789abcdef"
VAULT_PASSPHRASE = "parity-test-pass"
BACKUP_PASSPHRASE = "super-secret-backup-pass-123"
HOMEKIT_SETUP_CODE = "314-15-926"
BUS_ID = "parity-test"
UNKNOWN_UUID = "00000000-0000-4000-8000-000000000099"
VALID_INTEGRATION_STATES = frozenset(("starting", "running", "failed", "retrying", "stopped"))
W17_REQUIRED_SCHEMAS = (
    "energy_daily@1",
    "printer3d@1",
    "media_player@1",
    "scene@1",
    "home.layout@1",
    "integration.status@1",
    "adapter.health@1",
    "device.toggle.response@1",
    "color_temp@1",
    "color@1",
)
W17_RUST_CORE_SCHEMAS = (
    "adapter.health@1",
    "color@1",
    "color_temp@1",
    "device.toggle.response@1",
    "home.layout@1",
    "integration.status@1",
    "scene@1",
)

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

CORE_SCHEMAS = (
    "switch@1",
    "brightness@1",
    "color@1",
    "color_temp@1",
    "availability@1",
    "occupancy@1",
    "name@1",
    "sun@1",
    "sun.transition@1",
    "clock.tick@1",
    "device.toggle.request@1",
    "identify.request@1",
)

VAULT_ERROR_PATTERNS = (
    "corrupt persisted oauth bundle",
    "vaultdamaged",
    "pairing entry in the vault is damaged",
)


@dataclass
class SideResult:
    ok: bool
    detail: str
    data: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class TestOutcome:
    test: str
    rust_ok: bool
    blood_ok: bool
    diff_ok: bool
    rust_detail: str
    blood_detail: str
    diff_detail: str
    rust_errors: list[str] = field(default_factory=list)
    blood_errors: list[str] = field(default_factory=list)
    rust_data: dict[str, Any] = field(default_factory=dict)
    blood_data: dict[str, Any] = field(default_factory=dict)
    rust_skipped: bool = False


@dataclass
class SseFrame:
    event: str
    event_id: str | None
    data: str


def base_env(home_dir: Path) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(home_dir),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "TZ": "UTC",
        "WRATH_ROOT_TOKEN": ROOT_TOKEN,
        "WRATH_VAULT_PASSPHRASE": VAULT_PASSPHRASE,
        "WRATH_HOMEKIT_CODE": HOMEKIT_SETUP_CODE,
        "WRATH_HUE_APP_KEY": HUE_APP_KEY,
        "TEST_NEST_CLIENT_SECRET": "parity-nest-client-secret",
        "TEST_NEST_REFRESH_TOKEN": "parity-nest-refresh-token",
    }
    return env


def _short(obj: Any, limit: int = 240) -> str:
    text = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, default=str)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def http_request(
    method: str,
    url: str,
    token: str | None = None,
    body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes, Any]:
    """Perform an HTTP request without raising on non-2xx responses."""
    hdrs: dict[str, str] = {"Accept": "application/json, text/markdown, */*"}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    raw_body: bytes | None = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            raw_body = bytes(body)
        elif isinstance(body, str):
            raw_body = body.encode("utf-8")
        else:
            raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    if headers:
        hdrs.update(headers)

    req = urllib.request.Request(url, data=raw_body, headers=hdrs, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(resp.status)
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            data = resp.read()
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        data = exc.read()
    except Exception as exc:
        return 0, {}, str(exc).encode("utf-8"), None

    parsed: Any = None
    if data:
        try:
            parsed = json.loads(data.decode("utf-8"))
        except Exception:
            parsed = None
    return status, resp_hdrs, data, parsed


class SseClient:
    """Minimal threaded SSE reader over http.client."""

    def __init__(self, host: str, port: int, path_and_query: str, token: str, timeout: float = 5.0) -> None:
        self.host = host
        self.port = port
        self.path_and_query = path_and_query
        self.token = token
        self.timeout = timeout
        self.status = 0
        self.frames: list[SseFrame] = []
        self._queue: queue.Queue[SseFrame | None] = queue.Queue()
        self._stop = threading.Event()
        self._conn: http.client.HTTPConnection | None = None
        self._thread: threading.Thread | None = None
        self.error: str | None = None

    def connect(self) -> int:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        conn.request(
            "GET",
            self.path_and_query,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "text/event-stream",
            },
        )
        resp = conn.getresponse()
        self.status = int(resp.status)
        self._conn = conn
        if self.status != 200:
            try:
                self.error = resp.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            conn.close()
            self._conn = None
            return self.status

        if conn.sock is not None:
            conn.sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._read_loop, args=(resp,), daemon=True)
        self._thread.start()
        return self.status

    def _read_loop(self, resp: http.client.HTTPResponse) -> None:
        ev_name = "message"
        ev_id: str | None = None
        data_lines: list[str] = []
        try:
            while not self._stop.is_set():
                try:
                    raw = resp.fp.readline()  # type: ignore[union-attr]
                except (TimeoutError, OSError):
                    continue
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line == "":
                    if data_lines:
                        frame = SseFrame(event=ev_name, event_id=ev_id, data="\n".join(data_lines))
                        self.frames.append(frame)
                        self._queue.put(frame)
                    ev_name = "message"
                    ev_id = None
                    data_lines = []
                    continue
                if line.startswith(":"):
                    continue
                if ":" in line:
                    field_name, value = line.split(":", 1)
                    if value.startswith(" "):
                        value = value[1:]
                else:
                    field_name, value = line, ""
                if field_name == "event":
                    ev_name = value
                elif field_name == "id":
                    ev_id = value
                elif field_name == "data":
                    data_lines.append(value)
        except Exception as exc:
            if not self._stop.is_set():
                self.error = str(exc)
        finally:
            self._queue.put(None)

    def wait_for(self, predicate: Callable[[list[SseFrame]], bool], timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate(self.frames):
                return True
            remaining = max(0.05, min(0.25, deadline - time.monotonic()))
            try:
                item = self._queue.get(timeout=remaining)
            except queue.Empty:
                continue
            if item is None:
                return predicate(self.frames)
        return predicate(self.frames)

    def close(self) -> None:
        self._stop.set()
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                if conn.sock is not None:
                    conn.sock.shutdown(2)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class DaemonProcess:
    """Lifecycle wrapper for a single wrathd process."""

    def __init__(
        self,
        label: str,
        binary: Path,
        config_path: Path,
        port: int,
        log_path: Path,
        env: dict[str, str],
        extra_args: list[str] | None = None,
    ) -> None:
        self.label = label
        self.binary = binary
        self.config_path = config_path
        self.port = port
        self.log_path = log_path
        self.env = env
        self.extra_args: list[str] = list(extra_args) if extra_args else []
        self.proc: subprocess.Popen[bytes] | None = None
        self._log_file: Any = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_file = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [str(self.binary), "--config", str(self.config_path), "run", *self.extra_args],
            env=self.env,
            cwd=str(self.config_path.parent),
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
        )

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def read_log(self) -> str:
        if self._log_file is not None:
            try:
                self._log_file.flush()
            except OSError:
                pass
        if not self.log_path.exists():
            return ""
        return self.log_path.read_text(encoding="utf-8", errors="replace")

    def wait_ready(self, timeout: float = 20.0) -> tuple[bool, str]:
        deadline = time.monotonic() + timeout
        last_err = "never responded"
        while time.monotonic() < deadline:
            if not self.is_alive():
                rc = self.proc.returncode if self.proc is not None else None
                tail = "\n".join(self.read_log().splitlines()[-25:])
                return False, f"{self.label} exited early (rc={rc}): {tail}"
            status, _hdrs, raw, _js = http_request("GET", f"{self.base_url}/v1/health", timeout=2.0)
            if status == 200:
                return True, "ok"
            last_err = f"status={status} body={raw[:160]!r}"
            time.sleep(0.2)
        tail = "\n".join(self.read_log().splitlines()[-20:])
        return False, f"{self.label} readiness timeout ({last_err}): {tail}"

    def wait_discovery(self, min_devices: int = 5, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.is_alive():
            status, _h, _r, js = http_request("GET", f"{self.base_url}/v1/devices", token=ROOT_TOKEN, timeout=2.0)
            if status == 200 and isinstance(js, dict):
                devs = js.get("devices") or []
                paths = {d.get("path") for d in devs if isinstance(d, dict)}
                has_hue = HUE_PATH_LAMP in paths
                has_lutron = LUTRON_PATH_SINK in paths
                if len(devs) >= min_devices and has_hue and has_lutron:
                    # Wait briefly for connectivity/status facts to finish projecting.
                    time.sleep(0.4)
                    return
            time.sleep(0.25)

    def stop_sigterm(self, timeout: float = 8.0) -> tuple[bool, int | None]:
        """Send SIGTERM, wait up to timeout for exit, else SIGKILL. Returns (exited_on_sigterm, returncode)."""
        proc = self.proc
        self.proc = None
        clean = True
        rc: int | None = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.SIGTERM)
                    rc = int(proc.wait(timeout=timeout))
                except subprocess.TimeoutExpired:
                    clean = False
                    proc.kill()
                    try:
                        rc = int(proc.wait(timeout=3.0))
                    except subprocess.TimeoutExpired:
                        rc = None
                except OSError:
                    rc = proc.poll()
            else:
                rc = proc.returncode
        if self._log_file is not None:
            try:
                self._log_file.flush()
                self._log_file.close()
            except OSError:
                pass
            self._log_file = None
        return clean, rc

    def stop(self) -> None:
        self.stop_sigterm(timeout=5.0)


def write_wrath_config(
    cfg_path: Path,
    data_dir: Path,
    http_port: int,
    hk_port: int,
    sun: MockSun,
    include_bridges: bool = True,
    hue_base_url: str | None = None,
    certs: TestCerts | None = None,
    insteon_serial_port: str | None = None,
    insteon_devices: dict[str, str] | None = None,
    include_homekit: bool = True,
    include_lutron: bool = True,
    extra_toml: str = "",
) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "[daemon]",
        f'bus_id = "{BUS_ID}"',
        f'bind_addr = "127.0.0.1:{http_port}"',
        f'data_dir = "{data_dir}"',
        f'state_db = "{data_dir / "state.db"}"',
        'root_token = "${WRATH_ROOT_TOKEN}"',
        'log_level = "info"',
        "",
        "[vault]",
        "enabled = true",
        f'path = "{data_dir / "vault.bin"}"',
        'passphrase = "${WRATH_VAULT_PASSPHRASE}"',
        "",
        "[clock]",
        "enabled = true",
        "",
        sun.config_toml().rstrip("\n"),
        "",
        "[flows]",
        "enabled = true",
        "",
    ]
    if include_homekit:
        lines.extend(
            [
                "[homekit]",
                "enabled = true",
                f'bind_addr = "127.0.0.1:{hk_port}"',
                'bridge_name = "Wrath Parity"',
                'host_name = "wrath-parity.local"',
                'setup_code = "${WRATH_HOMEKIT_CODE}"',
                f'pairing_store_path = "{data_dir / "homekit-pairings.json"}"',
                'scope = "/**"',
                "advertise_mdns = false",
                "",
            ]
        )
    if include_bridges and hue_base_url is not None and certs is not None:
        lines.extend(
            [
                "[hue]",
                "enabled = true",
                f'base_url = "{hue_base_url}"',
                'application_key = "${WRATH_HUE_APP_KEY}"',
                'owned_prefix = "/hue"',
                'allowed_cidrs = ["127.0.0.1/32"]',
                f'pinned_ca_pem_path = "{certs.hue_ca_cert}"',
                "",
            ]
        )
        if include_lutron:
            lines.extend(
                [
                    "[lutron]",
                    "enabled = true",
                    'host = "127.0.0.1"',
                    f'server_name = "{LUTRON_SERVER_NAME}"',
                    'owned_prefix = "/lutron"',
                    f'ca_cert_path = "{certs.lutron_ca_cert}"',
                    f'client_cert_path = "{certs.lutron_client_cert}"',
                    f'client_key_path = "{certs.lutron_client_key}"',
                    'allowed_cidrs = ["127.0.0.1/32"]',
                    "friendly_paths = true",
                    "",
                ]
            )
    if insteon_serial_port is not None:
        lines.extend(
            [
                "[insteon]",
                "enabled = true",
                'owned_prefix = "/insteon"',
                f'serial_port = "{insteon_serial_port}"',
                "poll_initial_status = true",
                "",
            ]
        )
        if insteon_devices:
            lines.append("[insteon.devices]")
            for addr, dev_path in sorted(insteon_devices.items()):
                lines.append(f'"{addr}" = "{dev_path}"')
            lines.append("")
    if extra_toml:
        lines.append(extra_toml.rstrip("\n"))
        lines.append("")
    cfg_path.write_text("\n".join(lines), encoding="utf-8")


def write_rooms_toml(data_dir: Path) -> None:
    cfg_dir = data_dir / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    content = "\n".join(
        [
            "[[rooms]]",
            'id = "living-room"',
            'name = "Living Room"',
            "thing_paths = [",
            f'    "{HUE_PATH_LAMP}",',
            f'    "{HUE_PATH_HALL}",',
            "]",
            "",
            "[[rooms]]",
            'id = "kitchen"',
            'name = "Kitchen"',
            "thing_paths = [",
            f'    "{LUTRON_PATH_SINK}",',
            f'    "{LUTRON_PATH_CABINET}",',
            "]",
            "",
            "[device_names]",
            f'"{HUE_PATH_LAMP}" = "Reading Lamp"',
            "",
        ]
    )
    (cfg_dir / "rooms.toml").write_text(content, encoding="utf-8")


def write_hue_paths(data_dir: Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "owned_prefix": "/hue",
        "paths": HUE_PATHS_MAP,
    }
    target = data_dir / "hue-paths.json"
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(target, 0o600)


def run_cmd(
    args: list[str],
    env: dict[str, str],
    cwd: Path,
    timeout: float = 15.0,
    stdin_bytes: bytes | None = None,
) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            env=env,
            cwd=str(cwd),
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return (
            int(proc.returncode),
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
        )
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else str(exc.stdout or "")
        err = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else str(exc.stderr or "")
        return -1, out, f"TIMEOUT after {timeout}s: {err}"
    except Exception as exc:
        return -1, "", str(exc)


def seed_vault_and_agent(rust_wrathd: Path, seed_dir: Path, sun: MockSun) -> tuple[Path, Path, str]:
    """Use Rust wrathd to create a real vault.bin v2 (with Nest OAuth bundle) and mint an agent token."""
    seed_dir.mkdir(parents=True, exist_ok=True)
    data_dir = seed_dir / "data"
    cfg_path = seed_dir / "wrath.toml"
    write_wrath_config(
        cfg_path=cfg_path,
        data_dir=data_dir,
        http_port=pick_free_port(),
        hk_port=pick_free_port(),
        sun=sun,
        include_bridges=False,
    )
    env = base_env(seed_dir)

    rc, out, err = run_cmd(
        [
            str(rust_wrathd),
            "--config",
            str(cfg_path),
            "vault",
            "seal-oauth",
            "--adapter",
            "/adapters/nest",
            "--name",
            "nest_oauth",
            "--token-url",
            "https://oauth2.googleapis.com/token",
            "--allowed-host",
            "smartdevicemanagement.googleapis.com",
            "--allowed-host",
            "oauth2.googleapis.com",
            "--client-id",
            "parity-nest-client",
            "--client-secret-env",
            "TEST_NEST_CLIENT_SECRET",
            "--refresh-token-env",
            "TEST_NEST_REFRESH_TOKEN",
        ],
        env=env,
        cwd=seed_dir,
    )
    if rc != 0:
        raise RuntimeError(f"failed to seal Nest OAuth in seed vault (rc={rc}): {out} {err}")

    rc, out, err = run_cmd(
        [
            str(rust_wrathd),
            "--config",
            str(cfg_path),
            "access",
            "mint",
            "--id",
            "/principals/assistant",
            "--role",
            "agent",
            "--name",
            "Assistant",
            "--json",
        ],
        env=env,
        cwd=seed_dir,
    )
    if rc != 0:
        raise RuntimeError(f"failed to mint agent token (rc={rc}): {out} {err}")
    minted = json.loads(out)
    agent_token = str(minted.get("bearer_token") or "")
    if not agent_token:
        raise RuntimeError(f"access mint returned no bearer_token: {out}")

    vault_path = data_dir / "vault.bin"
    state_db = data_dir / "state.db"
    if not vault_path.exists():
        raise RuntimeError(f"seed vault.bin not created at {vault_path}")
    return vault_path, state_db, agent_token


def copy_if_exists(src: Path, dst: Path, mode: int = 0o600) -> None:
    if src.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        os.chmod(dst, mode)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_internal_path(path: str) -> bool:
    """Return True for internal daemon bookkeeping paths excluded from T04 user-device diff."""
    if path in ("/adapters", "/system"):
        return True
    if path.startswith("/adapters/") or path.startswith("/system/"):
        return True
    if path.endswith(("/connection", "/bridge", "/plm")):
        return True
    return False


def _parse_vault_list(stdout: str) -> tuple[set[tuple[str, str]], str | None]:
    """Parse Rust ({"secrets":[...]}) or Blood ([...]) `vault list` JSON into {(adapter, name)}."""
    try:
        parsed = json.loads(stdout)
    except Exception as exc:
        return set(), f"invalid vault list JSON: {exc} ({_short(stdout, 160)})"
    if isinstance(parsed, dict) and isinstance(parsed.get("secrets"), list):
        raw_items = parsed["secrets"]
    elif isinstance(parsed, list):
        raw_items = parsed
    else:
        return set(), f"unexpected vault list JSON shape: {_short(parsed, 160)}"
    entries: set[tuple[str, str]] = set()
    for item in raw_items:
        if isinstance(item, dict):
            adapter = str(item.get("adapter") or "")
            name = str(item.get("name") or "")
            if adapter and name:
                entries.add((adapter, name))
    return entries, None


def _find_vault_error_matches(log_text: str) -> list[str]:
    lower = log_text.lower()
    return [pat for pat in VAULT_ERROR_PATTERNS if pat in lower]


def _seal_nest_oauth(rust_wrathd: Path, cfg_path: Path, env: dict[str, str], cwd: Path) -> tuple[int, str, str]:
    return run_cmd(
        [
            str(rust_wrathd),
            "--config",
            str(cfg_path),
            "vault",
            "seal-oauth",
            "--adapter",
            "/adapters/nest",
            "--name",
            "nest_oauth",
            "--token-url",
            "https://oauth2.googleapis.com/token",
            "--allowed-host",
            "smartdevicemanagement.googleapis.com",
            "--allowed-host",
            "oauth2.googleapis.com",
            "--client-id",
            "parity-nest-client",
            "--client-secret-env",
            "TEST_NEST_CLIENT_SECRET",
            "--refresh-token-env",
            "TEST_NEST_REFRESH_TOKEN",
        ],
        env=env,
        cwd=cwd,
    )


def _write_insteon_catalog(
    data_dir: Path,
    modem_addr: str = INSTEON_PLM_ADDR_STR,
    dimmer_addr: str = INSTEON_DIMMER_ADDR_STR,
) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 1,
        "modem": modem_addr,
        "devices": {
            dimmer_addr: {"devcat": 1, "subcat": 32, "firmware": 68},
        },
    }
    target = data_dir / "insteon-catalog.json"
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(target, 0o600)


def _wait_until(predicate: Callable[[], bool], timeout: float = 5.0, interval: float = 0.15) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _has_hue_lamp_off_put(writes: list[Any], light_id: str = HUE_LIGHT_LAMP_ID) -> bool:
    target = f"/clip/v2/resource/light/{light_id}"
    return any(
        str(m).upper() == "PUT" and p == target and isinstance(b, dict) and b.get("on") == {"on": False}
        for (m, p, _h, b) in writes
    )


def _has_lutron_zone_off(writes: list[dict[str, Any]], zone_url: str = "/zone/1/commandprocessor") -> bool:
    for msg in writes:
        if msg.get("CommuniqueType") != "CreateRequest":
            continue
        hdr = msg.get("Header") or {}
        if hdr.get("Url") == zone_url and MockLutronServer._extract_level(msg.get("Body")) == 0:
            return True
    return False


def _has_hue_color_temp_put(writes: list[Any], light_id: str = HUE_LIGHT_LAMP_ID) -> bool:
    lamp_clip = f"/clip/v2/resource/light/{light_id}"
    return any(
        str(m).upper() == "PUT"
        and p == lamp_clip
        and isinstance(b, dict)
        and isinstance(b.get("color_temperature"), dict)
        and "mirek" in b["color_temperature"]
        for (m, p, _h, b) in writes
    )


def _error_code(js: Any) -> str | None:
    if not isinstance(js, dict):
        return None
    nested = js.get("error")
    if isinstance(nested, dict) and isinstance(nested.get("code"), str):
        return nested["code"]
    if isinstance(js.get("code"), str):
        return js["code"]
    return None


def _device_id(dev: dict[str, Any] | None) -> str | None:
    if not isinstance(dev, dict):
        return None
    for key in ("id", "thing_id"):
        raw = dev.get(key)
        if isinstance(raw, dict):
            raw = raw.get("id")
        if isinstance(raw, str) and raw:
            return raw
    return None


def _zone_active_lights(dev: dict[str, Any] | None) -> int | None:
    if not isinstance(dev, dict):
        return None
    state = dev.get("state")
    if isinstance(state, dict):
        val = state.get("active_lights")
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    return None


def _sse_has_connected(frames: list[SseFrame]) -> bool:
    for frame in frames:
        if frame.event == "control":
            try:
                obj = json.loads(frame.data)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and obj.get("type") == "connected":
                return True
    return False


def _sse_extract_event(frame: SseFrame) -> tuple[str | None, str | None]:
    if frame.event != "wrath":
        return None, None
    try:
        obj = json.loads(frame.data)
    except json.JSONDecodeError:
        return None, None
    if not isinstance(obj, dict):
        return None, None
    ev = obj.get("event") if isinstance(obj.get("event"), dict) else obj
    path = ev.get("path") if isinstance(ev.get("path"), str) else None
    schema = ev.get("schema") if isinstance(ev.get("schema"), str) else None
    return path, schema


def _wait_for_paths(base_url: str, required_paths: set[str], timeout: float = 10.0) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    last: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        st, devs, _ = fetch_devices(base_url)
        if st == 200:
            last = devs
            present = {str(d.get("path")) for d in devs if d.get("path")}
            if required_paths.issubset(present):
                return devs
        time.sleep(0.2)
    return last


def fetch_devices(base_url: str) -> tuple[int, list[dict[str, Any]], Any]:
    st, _h, _r, js = http_request("GET", f"{base_url}/v1/devices", token=ROOT_TOKEN)
    if st == 200 and isinstance(js, dict) and isinstance(js.get("devices"), list):
        return st, [d for d in js["devices"] if isinstance(d, dict)], js
    return st, [], js


def find_device(devices: list[dict[str, Any]], path: str) -> dict[str, Any] | None:
    for dev in devices:
        if dev.get("path") == path:
            return dev
    return None


def poll_device(
    base_url: str,
    path: str,
    predicate: Callable[[dict[str, Any]], bool],
    timeout: float = 5.0,
) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        st, devs, _ = fetch_devices(base_url)
        if st == 200:
            dev = find_device(devs, path)
            if dev is not None:
                last = dev
                if predicate(dev):
                    return dev
        time.sleep(0.15)
    return last


def device_is_on(dev: dict[str, Any] | None) -> bool | None:
    if not isinstance(dev, dict):
        return None
    state = dev.get("state")
    if isinstance(state, dict):
        if "on" in state and isinstance(state["on"], bool):
            return state["on"]
        sw = state.get("switch")
        if isinstance(sw, dict) and isinstance(sw.get("on"), bool):
            return sw["on"]
    summary = str(dev.get("summary") or "").lower()
    if summary.startswith("on"):
        return True
    if summary.startswith("off"):
        return False
    return None


def _submit_request(base_url: str, path: str, schema: str, payload: dict[str, Any]) -> tuple[int, Any, bytes]:
    body = {"path": path, "schema": schema, "payload": payload, "deadline_ms": 5000}
    st, _h, raw, js = http_request("POST", f"{base_url}/v1/requests", token=ROOT_TOKEN, body=body, timeout=10.0)
    return st, js, raw


def _check_request_response(label: str, st: int, js: Any, raw: bytes, errors: list[str]) -> dict[str, Any]:
    if st != 200:
        errors.append(f"{label}: expected HTTP 200, got {st} ({_short(raw.decode('utf-8', 'replace'), 120)})")
        return {"status": st}
    if not isinstance(js, dict):
        errors.append(f"{label}: expected JSON object RequestResponse, got {type(js).__name__}: {_short(js, 120)}")
        return {"status": st, "type": type(js).__name__}
    has_cid = "correlation_id" in js and bool(js["correlation_id"])
    has_outcome = "outcome" in js and isinstance(js["outcome"], dict)
    if not has_cid:
        errors.append(f"{label}: missing correlation_id")
    if not has_outcome:
        errors.append(f"{label}: missing outcome object")
    return {
        "status": st,
        "has_correlation_id": has_cid,
        "has_outcome": has_outcome,
        "outcome_kind": js.get("outcome", {}).get("kind") if isinstance(js.get("outcome"), dict) else None,
        "outcome_schema": js.get("outcome", {}).get("schema") if isinstance(js.get("outcome"), dict) else None,
    }


def _mcp_probe(
    binary: Path,
    cfg_path: Path,
    base_url: str,
    home_dir: Path,
    agent_token: str | None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(home_dir),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "TZ": "UTC",
    }
    if agent_token is not None:
        env["WRATH_AGENT_TOKEN"] = agent_token

    args = [str(binary), "--url", base_url, "--config", str(cfg_path)]
    if agent_token is None:
        rc, out, err = run_cmd(args, env=env, cwd=home_dir, timeout=timeout)
        return {"exit_code": rc, "stdout": _short(out, 200), "stderr": _short(err, 200)}

    proc = subprocess.Popen(
        args,
        env=env,
        cwd=str(home_dir),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None
    responses: dict[Any, dict[str, Any]] = {}
    raw_lines: list[str] = []
    try:
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "wrath-parity", "version": "1.0"},
            },
        }
        list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        proc.stdin.write((json.dumps(init_req) + "\n").encode("utf-8"))
        proc.stdin.write((json.dumps(list_req) + "\n").encode("utf-8"))
        proc.stdin.flush()

        deadline = time.monotonic() + timeout
        fd = proc.stdout.fileno()
        buf = bytearray()
        eof = False

        def _consume_line(raw_b: bytes) -> None:
            line = raw_b.decode("utf-8", errors="replace").strip()
            if not line:
                return
            raw_lines.append(line)
            try:
                msg = json.loads(line)
                if isinstance(msg, dict) and "id" in msg:
                    responses[msg["id"]] = msg
            except json.JSONDecodeError:
                pass

        while time.monotonic() < deadline and not (1 in responses and 2 in responses):
            wait_s = min(0.2, max(0.0, deadline - time.monotonic()))
            ready, _, _ = select.select([fd], [], [], wait_s)
            if ready:
                chunk = os.read(fd, 65536)
                if not chunk:
                    eof = True
                else:
                    buf.extend(chunk)
            nl = buf.find(b"\n")
            while nl != -1:
                line_b = bytes(buf[:nl])
                del buf[: nl + 1]
                _consume_line(line_b)
                nl = buf.find(b"\n")
            if eof:
                if buf:
                    _consume_line(bytes(buf))
                    buf.clear()
                break
            if proc.poll() is not None and not ready and not select.select([fd], [], [], 0.05)[0]:
                break
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)

    stderr_text = ""
    if proc.stderr is not None:
        try:
            stderr_text = proc.stderr.read().decode("utf-8", errors="replace")
        except OSError:
            pass

    init_resp = responses.get(1)
    list_resp = responses.get(2)
    tools_list = None
    est_tokens = None
    tool_names: list[str] = []
    if isinstance(list_resp, dict) and isinstance(list_resp.get("result"), dict):
        tools_val = list_resp["result"].get("tools")
        if isinstance(tools_val, list):
            tools_list = tools_val
            compact = json.dumps(tools_val, separators=(",", ":")).encode("utf-8")
            est_tokens = (len(compact) + 3) // 4
            tool_names = sorted(str(t.get("name")) for t in tools_val if isinstance(t, dict) and t.get("name"))

    return {
        "init_ok": isinstance(init_resp, dict) and "result" in init_resp and "error" not in init_resp,
        "list_ok": isinstance(tools_list, list) and len(tools_list) > 0,
        "tool_count": len(tool_names),
        "tool_names": tool_names,
        "estimated_tokens": est_tokens,
        "raw_line_count": len(raw_lines),
        "stderr": _short(stderr_text, 240),
    }


def _run_suite_for_side(
    label: str,
    bin_dir: Path,
    daemon: DaemonProcess,
    cfg_path: Path,
    home_dir: Path,
    env: dict[str, str],
    agent_token: str,
    hue: MockHueServer,
    lutron: MockLutronServer,
) -> dict[str, SideResult]:
    base = daemon.base_url
    results: dict[str, SideResult] = {}

    def run_one(name: str, fn: Callable[[], SideResult]) -> None:
        try:
            results[name] = fn()
        except Exception as exc:
            results[name] = SideResult(ok=False, detail=f"exception: {exc}", errors=[f"{type(exc).__name__}: {exc}"])

    # T01_auth_and_public
    def t01() -> SideResult:
        errors: list[str] = []
        statuses: dict[str, int] = {}
        unauth_targets = [
            ("GET", "/v1/devices", None),
            ("POST", "/v1/requests", {"path": HUE_PATH_LAMP, "schema": "switch@1", "payload": {"on": True}}),
            ("GET", "/v1/grants", None),
            ("GET", "/v1/rooms", None),
            ("GET", "/v1/approvals", None),
        ]
        for method, path, body in unauth_targets:
            st, _h, _r, _j = http_request(method, base + path, token=None, body=body)
            statuses[f"unauth {method} {path}"] = st
            if st != 401:
                errors.append(f"unauth {method} {path} returned {st}, expected 401")

        pub_targets = [
            ("GET", "/v1/health", None),
            ("GET", "/v1/openapi.json", ROOT_TOKEN),
        ]
        for method, path, tok in pub_targets:
            st, _h, raw, _j = http_request(method, base + path, token=tok)
            key = ("auth " if tok else "unauth ") + f"{method} {path}"
            statuses[key] = st
            if st != 200:
                errors.append(f"{key} returned {st}, expected 200 ({_short(raw.decode('utf-8', 'replace'), 100)})")

        # Rust 0.1.0 does not serve /skill.md (404); check optionally on Blood without diffing against Rust.
        st_skill, _h, raw_skill, _j = http_request("GET", f"{base}/skill.md", token=None)
        if label == "blood" and st_skill != 200:
            errors.append(
                f"unauth GET /skill.md returned {st_skill}, expected 200 ({_short(raw_skill.decode('utf-8', 'replace'), 100)})"
            )

        return SideResult(
            ok=not errors,
            detail="ok" if not errors else "; ".join(errors[:2]),
            data={"statuses": statuses, "skill_md_status": st_skill},
            errors=errors,
        )

    # T02_hub_and_integrations
    def t02() -> SideResult:
        errors: list[str] = []
        st_hub, _h, raw_hub, hub = http_request("GET", f"{base}/v1/hub", token=None)
        hub_view: dict[str, Any] = {}
        if st_hub != 200 or not isinstance(hub, dict):
            errors.append(f"/v1/hub status={st_hub} body={_short(raw_hub.decode('utf-8', 'replace'), 100)}")
        else:
            hub_view = {k: hub.get(k) for k in ("name", "hub_id", "api")}
            if hub.get("name") != "Wrath":
                errors.append(f"/v1/hub name={hub.get('name')!r}, expected 'Wrath'")
            if hub.get("hub_id") != BUS_ID:
                errors.append(f"/v1/hub hub_id={hub.get('hub_id')!r}, expected {BUS_ID!r}")
            if hub.get("api") != "v1":
                errors.append(f"/v1/hub api={hub.get('api')!r}, expected 'v1'")

        st_int, _h, raw_int, integ = http_request("GET", f"{base}/v1/integrations", token=ROOT_TOKEN)
        states: dict[str, str] = {}
        details: dict[str, str] = {}
        if st_int != 200 or not isinstance(integ, dict) or not isinstance(integ.get("integrations"), list):
            errors.append(f"/v1/integrations status={st_int} body={_short(raw_int.decode('utf-8', 'replace'), 120)}")
        else:
            for item in integ["integrations"]:
                if isinstance(item, dict) and item.get("id"):
                    eid = str(item["id"])
                    states[eid] = str(item.get("state"))
                    det = item.get("detail")
                    if det:
                        details[eid] = str(det)
            expected_ids = ("hue", "lutron", "homekit", "sun", "clock", "flows")
            for eid in expected_ids:
                if eid in states and states[eid] != "running":
                    det_str = f" detail={details[eid]!r}" if eid in details else ""
                    errors.append(f"integration {eid} state={states[eid]!r}, expected 'running'{det_str}")
            for eid, st_val in states.items():
                if eid not in expected_ids and st_val != "running":
                    det_str = f" detail={details[eid]!r}" if eid in details else ""
                    errors.append(f"enabled integration {eid} state={st_val!r}{det_str}")

        return SideResult(
            ok=not errors,
            detail=f"{len(states)} integrations" if not errors else "; ".join(errors[:2]),
            data={
                "hub": hub_view,
                "integrations": dict(sorted(states.items())),
                "integrations_detail": dict(sorted(details.items())),
            },
            errors=errors,
        )

    # T03_devices_and_rooms_parity
    def t03() -> SideResult:
        errors: list[str] = []
        st_d, devs, raw_d = fetch_devices(base)
        if st_d != 200:
            errors.append(f"/v1/devices status={st_d} body={_short(raw_d, 120)}")

        projected: dict[str, dict[str, Any]] = {}
        for d in devs:
            p = str(d.get("path") or "")
            if not p:
                continue
            projected[p] = {
                "name": d.get("name"),
                "room": d.get("room"),
                "room_id": d.get("room_id"),
                "kind": d.get("kind"),
                "available": d.get("available"),
                "summary": d.get("summary"),
                "integration": d.get("integration"),
            }

        lamp = projected.get(HUE_PATH_LAMP)
        if lamp is None:
            errors.append(f"missing Hue lamp {HUE_PATH_LAMP}")
        else:
            if lamp["name"] != "Reading Lamp":
                errors.append(f"Hue lamp name={lamp['name']!r}, expected 'Reading Lamp' (rooms.toml)")
            if lamp["room"] != "Living Room":
                errors.append(f"Hue lamp room={lamp['room']!r}, expected 'Living Room'")
            if lamp["available"] is not True:
                errors.append(f"Hue lamp available={lamp['available']!r}, expected True")

        hall = projected.get(HUE_PATH_HALL)
        if hall is None:
            errors.append(f"missing Hue offline bulb {HUE_PATH_HALL}")
        else:
            if hall["available"] is not False:
                errors.append(f"Hue offline bulb available={hall['available']!r}, expected False")

        if LUTRON_PATH_SINK not in projected:
            errors.append(f"missing Lutron switch {LUTRON_PATH_SINK}")
        if LUTRON_PATH_CABINET not in projected:
            errors.append(f"missing Lutron dimmer {LUTRON_PATH_CABINET}")
        if LUTRON_PATH_GARAGE_OCC not in projected:
            errors.append(f"missing Lutron occupancy {LUTRON_PATH_GARAGE_OCC}")
        if LUTRON_PATH_KITCHEN_OCC in projected:
            errors.append(f"empty-sensor occupancy {LUTRON_PATH_KITCHEN_OCC} should be excluded")

        st_r, _h, raw_r, rooms_js = http_request("GET", f"{base}/v1/rooms", token=ROOT_TOKEN)
        rooms_proj: dict[str, dict[str, Any]] = {}
        if st_r != 200 or not isinstance(rooms_js, dict) or not isinstance(rooms_js.get("rooms"), list):
            errors.append(f"/v1/rooms status={st_r} body={_short(raw_r.decode('utf-8', 'replace'), 120)}")
        else:
            for r in rooms_js["rooms"]:
                if isinstance(r, dict) and r.get("id"):
                    rooms_proj[str(r["id"])] = {
                        "name": r.get("name"),
                        "device_count": r.get("device_count"),
                    }

        return SideResult(
            ok=not errors,
            detail=f"{len(projected)} devices, {len(rooms_proj)} rooms" if not errors else "; ".join(errors[:2]),
            data={"devices": dict(sorted(projected.items())), "rooms": dict(sorted(rooms_proj.items()))},
            errors=errors,
        )

    # T04_paths_and_schemas
    def t04() -> SideResult:
        errors: list[str] = []
        st_p, _h, _r, p_js = http_request("GET", f"{base}/v1/paths", token=ROOT_TOKEN)
        path_keys: list[str] = []
        bad_uuids: list[str] = []
        if st_p != 200 or not isinstance(p_js, dict) or not isinstance(p_js.get("paths"), list):
            errors.append(f"/v1/paths status={st_p} body={_short(p_js, 120)}")
        else:
            for item in p_js["paths"]:
                if not isinstance(item, dict):
                    errors.append(f"/v1/paths non-object entry: {_short(item, 60)}")
                    continue
                p = item.get("primary_path") or item.get("path")
                if isinstance(p, str) and p:
                    path_keys.append(p)
                else:
                    errors.append(f"/v1/paths entry missing primary_path: {_short(item, 80)}")
                tid_raw = item.get("thing_id") if "thing_id" in item else item.get("id")
                tid = tid_raw.get("id") if isinstance(tid_raw, dict) else tid_raw
                if not isinstance(tid, str) or not UUID_RE.match(tid):
                    bad_uuids.append(f"{p}:{tid_raw!r}")
            if bad_uuids:
                errors.append(f"/v1/paths non-UUID ids: {bad_uuids[:3]}")

        st_s, _h, _r, s_js = http_request("GET", f"{base}/v1/schemas", token=ROOT_TOKEN)
        schema_names: list[str] = []
        bad_schemas: list[str] = []
        if st_s != 200 or not isinstance(s_js, dict) or not isinstance(s_js.get("schemas"), list):
            errors.append(f"/v1/schemas status={st_s} body={_short(s_js, 120)}")
        else:
            for item in s_js["schemas"]:
                if isinstance(item, str):
                    name = item
                elif isinstance(item, dict):
                    name = item.get("name") or item.get("schema")
                else:
                    name = None
                if not isinstance(name, str) or "@" not in name:
                    bad_schemas.append(repr(item))
                else:
                    schema_names.append(name)
            if bad_schemas:
                errors.append(f"/v1/schemas malformed entries: {bad_schemas[:3]}")
            schema_set = set(schema_names)
            missing_core = [s for s in CORE_SCHEMAS if s not in schema_set]
            if missing_core:
                errors.append(f"/v1/schemas missing core schemas: {missing_core}")

        all_paths = sorted(set(path_keys))
        user_paths = [p for p in all_paths if not _is_internal_path(p)]
        return SideResult(
            ok=not errors,
            detail=(
                f"{len(path_keys)} paths ({len(user_paths)} non-internal), {len(schema_names)} schemas"
                if not errors
                else "; ".join(errors[:2])
            ),
            data={
                "paths": all_paths,
                "user_paths": user_paths,
                "internal_paths_count": len(all_paths) - len(user_paths),
                "schemas": sorted(set(schema_names)),
            },
            errors=errors,
        )

    # T05_sse_retained_and_live
    def t05() -> SideResult:
        errors: list[str] = []
        client = SseClient("127.0.0.1", daemon.port, "/v1/events?include_retained=true&path_glob=%2F**&schema=*", ROOT_TOKEN)
        try:
            st = client.connect()
            if st != 200:
                errors.append(f"SSE connect failed status={st} err={client.error}")
                return SideResult(ok=False, detail=errors[0], data={"status": st}, errors=errors)

            def _has_connected(frames: list[SseFrame]) -> bool:
                for f in frames:
                    if f.event == "control":
                        try:
                            obj = json.loads(f.data)
                            if isinstance(obj, dict) and obj.get("type") == "connected":
                                return True
                        except json.JSONDecodeError:
                            pass
                return False

            def _extract_schema(frame: SseFrame) -> str | None:
                if frame.event != "wrath":
                    return None
                try:
                    obj = json.loads(frame.data)
                except json.JSONDecodeError:
                    return None
                if not isinstance(obj, dict):
                    return None
                if isinstance(obj.get("event"), dict) and isinstance(obj["event"].get("schema"), str):
                    return str(obj["event"]["schema"])
                if isinstance(obj.get("schema"), str):
                    return str(obj["schema"])
                return None

            got_connected = client.wait_for(_has_connected, timeout=4.0)
            if not got_connected:
                errors.append("missing event: control type=connected")

            got_layout = client.wait_for(
                lambda fs: any(_extract_schema(f) == "home.layout@1" for f in fs),
                timeout=4.0,
            )
            if not got_layout:
                errors.append("missing retained home.layout@1 wrath frame")

            retained_count = sum(1 for f in client.frames if f.event == "wrath")
            retained_schemas = sorted({s for s in (_extract_schema(f) for f in client.frames) if s})
            before_len = len(client.frames)

            # Trigger a live state change by turning off the Hue lamp.
            st_req, js_req, raw_req = _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": False})
            got_live = client.wait_for(
                lambda fs: any(f.event == "wrath" for f in fs[before_len:]),
                timeout=5.0,
            )
            if not got_live:
                errors.append(f"missing live event: wrath after switch@1 off (req status={st_req})")

            live_schemas = sorted({s for s in (_extract_schema(f) for f in client.frames[before_len:]) if s})

            # Restore lamp back to ON for T06.
            _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": True})
            poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is True, timeout=3.0)

            return SideResult(
                ok=not errors,
                detail=f"retained={retained_count} live={len(live_schemas)}" if not errors else "; ".join(errors[:2]),
                data={
                    "connected": got_connected,
                    "has_home_layout": got_layout,
                    "retained_wrath_count": retained_count,
                    "retained_schemas": retained_schemas,
                    "live_received": got_live,
                    "live_schemas": live_schemas,
                    "trigger_status": st_req,
                },
                errors=errors,
            )
        finally:
            client.close()

    # T06_actuate_hue_light_and_room
    def t06() -> SideResult:
        errors: list[str] = []
        hue.clear_writes()

        r1_st, r1_js, r1_raw = _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": False})
        r1 = _check_request_response("lamp switch off", r1_st, r1_js, r1_raw, errors)
        dev_after_off = poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is False, timeout=3.0)
        if device_is_on(dev_after_off) is not False:
            errors.append(f"lamp did not reflect OFF in /v1/devices (got {_short(dev_after_off, 120)})")

        r2_st, r2_js, r2_raw = _submit_request(base, HUE_PATH_LAMP, "brightness@1", {"level": 0.5})
        r2 = _check_request_response("lamp brightness 0.5", r2_st, r2_js, r2_raw, errors)
        poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is True, timeout=3.0)

        r3_st, r3_js, r3_raw = _submit_request(base, HUE_PATH_LAMP, "color_temp@1", {"kelvin": 2700})
        r3 = _check_request_response("lamp color_temp 2700", r3_st, r3_js, r3_raw, errors)

        r4_st, r4_js, r4_raw = _submit_request(base, HUE_PATH_ROOM_LIVING, "switch@1", {"on": True})
        r4 = _check_request_response("room switch on", r4_st, r4_js, r4_raw, errors)

        time.sleep(0.3)
        writes = [(m, p, b) for (m, p, _h, b) in hue.get_writes()]
        lamp_clip = f"/clip/v2/resource/light/{HUE_LIGHT_LAMP_ID}"
        gl_clip = f"/clip/v2/resource/grouped_light/{HUE_GROUPED_LIGHT_ID}"

        has_off_put = any(p == lamp_clip and isinstance(b, dict) and b.get("on") == {"on": False} for _, p, b in writes)
        has_br_put = any(
            p == lamp_clip
            and isinstance(b, dict)
            and isinstance(b.get("dimming"), dict)
            and abs(float(b["dimming"].get("brightness", -1)) - 50.0) <= 1.0
            for _, p, b in writes
        )
        has_ct_put = any(
            p == lamp_clip
            and isinstance(b, dict)
            and isinstance(b.get("color_temperature"), dict)
            and abs(int(b["color_temperature"].get("mirek", -1)) - 370) <= 1
            for _, p, b in writes
        )
        has_room_put = any(p == gl_clip and isinstance(b, dict) and b.get("on") == {"on": True} for _, p, b in writes)

        if not has_off_put:
            errors.append(f"missing Hue PUT {lamp_clip} on=false")
        if not has_br_put:
            errors.append(f"missing Hue PUT {lamp_clip} dimming.brightness~50")
        if not has_ct_put:
            errors.append(f"missing Hue PUT {lamp_clip} color_temperature.mirek~370")
        if not has_room_put:
            errors.append(f"missing Hue PUT {gl_clip} on=true")

        dev_final = poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is True, timeout=2.0)

        return SideResult(
            ok=not errors,
            detail=f"{len(writes)} Hue PUTs" if not errors else "; ".join(errors[:2]),
            data={
                "responses": {"off": r1, "brightness": r2, "color_temp": r3, "room_on": r4},
                "writes": [{"method": m, "path": p, "body": b} for (m, p, b) in writes],
                "checks": {
                    "off_put": has_off_put,
                    "brightness_put": has_br_put,
                    "color_temp_put": has_ct_put,
                    "room_put": has_room_put,
                },
                "final_lamp_summary": dev_final.get("summary") if dev_final else None,
            },
            errors=errors,
        )

    # T07_actuate_lutron_switch_and_dimmer
    def t07() -> SideResult:
        errors: list[str] = []
        lutron.clear_writes()

        r1_st, r1_js, r1_raw = _submit_request(base, LUTRON_PATH_SINK, "switch@1", {"on": False})
        r1 = _check_request_response("lutron switch off", r1_st, r1_js, r1_raw, errors)

        r2_st, r2_js, r2_raw = _submit_request(base, LUTRON_PATH_CABINET, "brightness@1", {"level": 0.4})
        r2 = _check_request_response("lutron dimmer 0.4", r2_st, r2_js, r2_raw, errors)

        sink_dev = poll_device(base, LUTRON_PATH_SINK, lambda d: device_is_on(d) is False, timeout=3.0)
        cab_dev = poll_device(base, LUTRON_PATH_CABINET, lambda d: device_is_on(d) is True, timeout=3.0)

        raw_writes = lutron.get_writes()
        simplified: list[dict[str, Any]] = []
        for msg in raw_writes:
            hdr = msg.get("Header") or {}
            url = hdr.get("Url")
            lvl = MockLutronServer._extract_level(msg.get("Body"))
            simplified.append({"type": msg.get("CommuniqueType"), "url": url, "level": lvl})

        has_sink_0 = any(w["url"] == "/zone/1/commandprocessor" and w["level"] == 0 for w in simplified)
        has_cab_40 = any(w["url"] == "/zone/2/commandprocessor" and w["level"] == 40 for w in simplified)
        if not has_sink_0:
            errors.append(f"missing Lutron CreateRequest /zone/1/commandprocessor level=0 (got {simplified})")
        if not has_cab_40:
            errors.append(f"missing Lutron CreateRequest /zone/2/commandprocessor level=40 (got {simplified})")
        if device_is_on(sink_dev) is not False:
            errors.append(f"Lutron switch did not reflect OFF (got {_short(sink_dev, 120)})")

        return SideResult(
            ok=not errors,
            detail=f"{len(simplified)} LEAP writes" if not errors else "; ".join(errors[:2]),
            data={
                "responses": {"switch_off": r1, "dimmer_40": r2},
                "writes": simplified,
                "zone_levels": lutron.get_zone_levels(),
                "sink_summary": sink_dev.get("summary") if sink_dev else None,
                "cabinet_summary": cab_dev.get("summary") if cab_dev else None,
            },
            errors=errors,
        )

    # T08_crud_rooms_and_rename
    def t08() -> SideResult:
        errors: list[str] = []
        _, devs, _ = fetch_devices(base)
        target = find_device(devs, HUE_PATH_LAMP) or find_device(devs, LUTRON_PATH_SINK)
        if target is None and devs:
            target = devs[0]
        if target is None or not target.get("id"):
            return SideResult(ok=False, detail="no device available for CRUD test", errors=["no device found"])

        dev_id = str(target["id"])
        dev_path = str(target["path"])

        st_c, _h, _r, made = http_request("POST", f"{base}/v1/rooms", token=ROOT_TOKEN, body={"name": "Office"})
        if st_c not in (200, 201) or not isinstance(made, dict):
            errors.append(f"POST /v1/rooms status={st_c} body={_short(made, 120)}")
            room_id = "office"
        else:
            room_id = str((made.get("room") or {}).get("id") or "office")

        st_p, _h, _r, patched = http_request("PATCH", f"{base}/v1/rooms/{room_id}", token=ROOT_TOKEN, body={"name": "Study"})
        if st_p != 200 or not isinstance(patched, dict) or (patched.get("room") or {}).get("name") != "Study":
            errors.append(f"PATCH /v1/rooms/{room_id} status={st_p} body={_short(patched, 120)}")

        st_rn, _h, _r, renamed = http_request("PATCH", f"{base}/v1/devices/{dev_id}", token=ROOT_TOKEN, body={"name": "Desk Spotlight"})
        if st_rn != 200:
            errors.append(f"PATCH /v1/devices/{dev_id} status={st_rn} body={_short(renamed, 120)}")

        st_mv, _h, _r, moved = http_request("PUT", f"{base}/v1/devices/{dev_id}/room", token=ROOT_TOKEN, body={"room": room_id})
        if st_mv != 200:
            errors.append(f"PUT /v1/devices/{dev_id}/room status={st_mv} body={_short(moved, 120)}")

        updated = poll_device(
            base,
            dev_path,
            lambda d: d.get("name") == "Desk Spotlight" and d.get("room") == "Study",
            timeout=3.0,
        )
        if updated is None or updated.get("name") != "Desk Spotlight" or updated.get("room") != "Study":
            errors.append(f"device after CRUD rename/move mismatch: {_short(updated, 140)}")

        st_del, _h, _r, deleted = http_request("DELETE", f"{base}/v1/rooms/{room_id}", token=ROOT_TOKEN)
        if st_del != 200:
            errors.append(f"DELETE /v1/rooms/{room_id} status={st_del} body={_short(deleted, 120)}")

        _, _h, _r, rooms_after = http_request("GET", f"{base}/v1/rooms", token=ROOT_TOKEN)
        remaining_ids = []
        if isinstance(rooms_after, dict) and isinstance(rooms_after.get("rooms"), list):
            remaining_ids = [str(r.get("id")) for r in rooms_after["rooms"] if isinstance(r, dict)]
        if room_id in remaining_ids:
            errors.append(f"deleted room {room_id} still present in /v1/rooms")

        return SideResult(
            ok=not errors,
            detail="ok" if not errors else "; ".join(errors[:2]),
            data={
                "target_path": dev_path,
                "create_status": st_c,
                "patch_room_status": st_p,
                "rename_status": st_rn,
                "move_status": st_mv,
                "delete_status": st_del,
                "verified_name": updated.get("name") if updated else None,
                "verified_room": updated.get("room") if updated else None,
                "remaining_rooms": sorted(remaining_ids),
            },
            errors=errors,
        )

    # T09_homekit_pairing_endpoint
    def t09() -> SideResult:
        errors: list[str] = []
        st, _h, raw, js = http_request("GET", f"{base}/v1/integrations/homekit/pairing", token=ROOT_TOKEN)
        if st != 200 or not isinstance(js, dict):
            errors.append(f"GET /v1/integrations/homekit/pairing status={st} body={_short(raw.decode('utf-8', 'replace'), 120)}")
            return SideResult(ok=False, detail=errors[0], data={"status": st}, errors=errors)

        for key in ("setup_code", "setup_uri", "paired", "locked"):
            if key not in js:
                errors.append(f"missing key {key!r}")
        if js.get("setup_code") != HOMEKIT_SETUP_CODE:
            errors.append(f"setup_code={js.get('setup_code')!r}, expected {HOMEKIT_SETUP_CODE!r}")
        uri = str(js.get("setup_uri") or "")
        if not uri.startswith("X-HM://"):
            errors.append(f"setup_uri={uri!r} does not start with X-HM://")
        if js.get("paired") is not False:
            errors.append(f"paired={js.get('paired')!r}, expected False")
        if js.get("locked") is not False:
            errors.append(f"locked={js.get('locked')!r}, expected False")

        return SideResult(
            ok=not errors,
            detail="ok" if not errors else "; ".join(errors[:2]),
            data={
                "setup_code": js.get("setup_code"),
                "setup_uri": js.get("setup_uri"),
                "paired": js.get("paired"),
                "locked": js.get("locked"),
            },
            errors=errors,
        )

    # T11_cli_and_mcp
    def t11() -> SideResult:
        errors: list[str] = []
        wrath_bin = bin_dir / "wrath"
        mcp_bin = bin_dir / "wrath-mcp"

        rc_dev, out_dev, err_dev = run_cmd([str(wrath_bin), "--config", str(cfg_path), "devices"], env=env, cwd=home_dir)
        if rc_dev != 0:
            errors.append(f"wrath devices rc={rc_dev}: {_short(err_dev or out_dev, 120)}")

        rc_json, out_json, err_json = run_cmd([str(wrath_bin), "--config", str(cfg_path), "--json", "devices"], env=env, cwd=home_dir)
        cli_json_ok = False
        if rc_json != 0:
            errors.append(f"wrath --json devices rc={rc_json}: {_short(err_json or out_json, 120)}")
        else:
            try:
                parsed = json.loads(out_json)
                cli_json_ok = isinstance(parsed, (dict, list))
            except json.JSONDecodeError as exc:
                errors.append(f"wrath --json devices invalid JSON: {exc}")

        rc_int, out_int, err_int = run_cmd([str(wrath_bin), "--config", str(cfg_path), "integrations"], env=env, cwd=home_dir)
        if rc_int != 0:
            errors.append(f"wrath integrations rc={rc_int}: {_short(err_int or out_int, 120)}")

        no_tok = _mcp_probe(mcp_bin, cfg_path, base, home_dir, agent_token=None)
        if no_tok.get("exit_code") != 2:
            errors.append(f"wrath-mcp without WRATH_AGENT_TOKEN exited {no_tok.get('exit_code')}, expected 2")

        with_tok = _mcp_probe(mcp_bin, cfg_path, base, home_dir, agent_token=agent_token)
        if not with_tok.get("init_ok"):
            errors.append(f"wrath-mcp initialize failed (stderr={with_tok.get('stderr')})")
        if not with_tok.get("list_ok"):
            errors.append(f"wrath-mcp tools/list failed (stderr={with_tok.get('stderr')})")
        est = with_tok.get("estimated_tokens")
        if est is None or est >= 1300:
            errors.append(f"wrath-mcp tools/list estimated tokens={est}, expected < 1300")

        return SideResult(
            ok=not errors,
            detail=f"mcp tools={with_tok.get('tool_count')} (~{est} tok)" if not errors else "; ".join(errors[:2]),
            data={
                "cli_devices_rc": rc_dev,
                "cli_json_devices_rc": rc_json,
                "cli_json_valid": cli_json_ok,
                "cli_integrations_rc": rc_int,
                "mcp_no_token_rc": no_tok.get("exit_code"),
                "mcp_init_ok": with_tok.get("init_ok"),
                "mcp_list_ok": with_tok.get("list_ok"),
                "mcp_tool_count": with_tok.get("tool_count"),
                "mcp_tool_names": with_tok.get("tool_names"),
                "mcp_estimated_tokens": est,
            },
            errors=errors,
        )

    # T12_flow_toggle_and_hold
    def t12() -> SideResult:
        errors: list[str] = []
        _, devs, _ = fetch_devices(base)
        lamp_before = find_device(devs, HUE_PATH_LAMP)
        before_on = device_is_on(lamp_before)
        if before_on is None:
            errors.append(f"could not determine initial Hue lamp state ({_short(lamp_before, 100)})")
            return SideResult(ok=False, detail=errors[0], errors=errors)

        hue.clear_writes()
        st_tog, js_tog, raw_tog = _submit_request(base, "/adapters/flow", "device.toggle.request@1", {"path": HUE_PATH_LAMP})
        tog_resp = _check_request_response("flow toggle", st_tog, js_tog, raw_tog, errors)

        expected_on = not before_on
        lamp_after = poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is expected_on, timeout=4.0)
        after_on = device_is_on(lamp_after)
        if after_on is not expected_on:
            errors.append(f"toggle did not flip lamp: before={before_on} expected={expected_on} after={after_on}")

        st_app, _h, raw_app, app_js = http_request("GET", f"{base}/v1/approvals", token=ROOT_TOKEN)
        approvals_count = 0
        missing_change = 0
        if st_app != 200 or not isinstance(app_js, dict) or not isinstance(app_js.get("approvals"), list):
            errors.append(f"GET /v1/approvals status={st_app} body={_short(raw_app.decode('utf-8', 'replace'), 120)}")
        else:
            for item in app_js["approvals"]:
                approvals_count += 1
                if isinstance(item, dict) and not item.get("change"):
                    missing_change += 1
            if missing_change > 0:
                errors.append(f"{missing_change} approval(s) missing 'change' string")

        st_rt, _h, raw_rt, rt_js = http_request("GET", f"{base}/v1/routines", token=ROOT_TOKEN)
        routines_count: int | None = None
        if st_rt == 200:
            if not isinstance(rt_js, dict) or not isinstance(rt_js.get("routines"), list):
                errors.append(f"GET /v1/routines malformed body={_short(raw_rt.decode('utf-8', 'replace'), 120)}")
            else:
                routines_count = len(rt_js["routines"])
        elif label == "blood" or st_rt != 404:
            # Rust wrath-protocol does not expose REST /v1/routines (returns 404); Blood must return 200.
            errors.append(f"GET /v1/routines status={st_rt} body={_short(raw_rt.decode('utf-8', 'replace'), 120)}")

        st_sc, _h, raw_sc, sc_js = http_request("GET", f"{base}/v1/scenes", token=ROOT_TOKEN)
        scenes_count: int | None = None
        if st_sc == 200:
            if not isinstance(sc_js, dict) or not isinstance(sc_js.get("scenes"), list):
                errors.append(f"GET /v1/scenes malformed body={_short(raw_sc.decode('utf-8', 'replace'), 120)}")
            else:
                scenes_count = len(sc_js["scenes"])
        elif label == "blood" or st_sc != 404:
            # Rust wrath-protocol does not expose REST /v1/scenes (returns 404); Blood must return 200.
            errors.append(f"GET /v1/scenes status={st_sc} body={_short(raw_sc.decode('utf-8', 'replace'), 120)}")

        return SideResult(
            ok=not errors,
            detail=(
                f"flipped {before_on}->{after_on}, approvals={approvals_count}, "
                f"routines={st_rt}, scenes={st_sc}"
                if not errors
                else "; ".join(errors[:2])
            ),
            data={
                "before_on": before_on,
                "after_on": after_on,
                "toggle_response": tog_resp,
                "approvals_status": st_app,
                "approvals_count": approvals_count,
                "approvals_missing_change": missing_change,
                "routines_status": st_rt,
                "routines_count": routines_count,
                "scenes_status": st_sc,
                "scenes_count": scenes_count,
            },
            errors=errors,
        )

    run_one("T01_auth_and_public", t01)
    run_one("T02_hub_and_integrations", t02)
    run_one("T03_devices_and_rooms_parity", t03)
    run_one("T04_paths_and_schemas", t04)
    run_one("T05_sse_retained_and_live", t05)
    run_one("T06_actuate_hue_light_and_room", t06)
    run_one("T07_actuate_lutron_switch_and_dimmer", t07)
    run_one("T08_crud_rooms_and_rename", t08)
    run_one("T09_homekit_pairing_endpoint", t09)
    # T20_request_errors_preview_and_undo
    def t20() -> SideResult:
        errors: list[str] = []
        data: dict[str, Any] = {}

        # 1. Unknown path -> 400 unknown_path
        st_unk, js_unk, raw_unk = _submit_request(base, "/hue/rooms/does-not-exist", "switch@1", {"on": True})
        unk_code = _error_code(js_unk)
        unk_txt = raw_unk.decode("utf-8", "replace")
        data["unknown_path_status"] = st_unk
        data["unknown_path_code"] = unk_code
        if st_unk != 400:
            errors.append(f"unknown path status={st_unk}, expected 400 (body={_short(unk_txt, 120)})")
        if label == "blood":
            nested = js_unk.get("error") if isinstance(js_unk, dict) else None
            if not isinstance(nested, dict) or nested.get("code") != "unknown_path":
                errors.append(f"blood unknown path missing nested error.code=unknown_path ({_short(js_unk, 120)})")
        elif unk_code not in (None, "unknown_path"):
            errors.append(f"unknown path code={unk_code!r}, expected 'unknown_path'")

        # 2. Preview missing path -> rejected (400 on Blood; 400/422 on Rust)
        st_pm, _h, raw_pm, _jpm = http_request(
            "POST",
            f"{base}/v1/requests/preview",
            token=ROOT_TOKEN,
            body={"schema": "switch@1", "payload": {"on": True}},
        )
        data["preview_missing_status"] = st_pm
        if label == "blood":
            if st_pm != 400:
                pm_txt = raw_pm.decode("utf-8", "replace")
                errors.append(f"preview missing path status={st_pm}, expected 400 ({_short(pm_txt, 120)})")
        elif st_pm not in (400, 422):
            pm_txt = raw_pm.decode("utf-8", "replace")
            errors.append(f"preview missing path status={st_pm}, expected 400/422 ({_short(pm_txt, 120)})")

        # 3. Preview valid path -> 200 ActuationPlan
        st_pv, _h, raw_pv, js_pv = http_request(
            "POST",
            f"{base}/v1/requests/preview",
            token=ROOT_TOKEN,
            body={"path": HUE_PATH_LAMP, "schema": "switch@1", "payload": {"on": False}, "deadline_ms": 5000},
        )
        data["preview_status"] = st_pv
        preview_ok = False
        if st_pv != 200 or not isinstance(js_pv, dict):
            pv_txt = raw_pv.decode("utf-8", "replace")
            errors.append(f"preview status={st_pv}, expected 200 ActuationPlan ({_short(pv_txt, 120)})")
        else:
            missing_keys = [k for k in ("revision", "hazard", "protected", "gate", "clamps") if k not in js_pv]
            if missing_keys:
                errors.append(f"preview ActuationPlan missing fields: {missing_keys}")
            elif not isinstance(js_pv.get("revision"), dict) or not isinstance(js_pv.get("gate"), dict) or not isinstance(js_pv.get("clamps"), list):
                errors.append(f"preview ActuationPlan malformed field types: {_short(js_pv, 140)}")
            else:
                preview_ok = True
        data["preview_ok"] = preview_ok

        # 4. Ensure lamp is ON, submit OFF request, and inspect change receipt
        _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": True})
        poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is True, timeout=3.0)
        _, devs_before, _ = fetch_devices(base)
        lamp_id = _device_id(find_device(devs_before, HUE_PATH_LAMP))

        st_req, js_req, raw_req = _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": False})
        _check_request_response("t20 switch off", st_req, js_req, raw_req, errors)
        poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is False, timeout=3.0)

        change = js_req.get("change") if isinstance(js_req, dict) else None
        undo_token: str | None = None
        if isinstance(change, dict):
            tok = change.get("undo_token")
            if change.get("state") == "confirmed" and isinstance(tok, str) and UUID_RE.match(tok) and isinstance(change.get("expires_at_ms"), int):
                undo_token = tok
            else:
                errors.append(f"malformed change receipt: {_short(change, 120)}")
        elif label == "blood":
            errors.append(f"blood RequestResponse missing change receipt (change={change!r})")
        data["has_change_receipt"] = undo_token is not None

        # 5. Undo with returned token (when issued), then confirm replay -> 404
        if undo_token is not None:
            st_u, _h, raw_u, js_u = http_request(
                "POST",
                f"{base}/v1/requests/undo",
                token=ROOT_TOKEN,
                body={"undo_token": undo_token},
            )
            data["undo_status"] = st_u
            if st_u != 200 or not isinstance(js_u, dict):
                u_txt = raw_u.decode("utf-8", "replace")
                errors.append(f"POST /v1/requests/undo status={st_u}, expected 200 ({_short(u_txt, 120)})")
            else:
                rev = js_u.get("reverted")
                skip_m = js_u.get("skipped_modified")
                unconf = js_u.get("unconfirmed")
                data["undo_reverted_count"] = len(rev) if isinstance(rev, list) else None
                data["undo_unconfirmed_count"] = len(unconf) if isinstance(unconf, list) else None
                if not isinstance(rev, list) or not isinstance(skip_m, list) or not isinstance(unconf, list):
                    errors.append(f"malformed UndoReport: {_short(js_u, 120)}")
                elif label == "blood":
                    if len(unconf) == 0:
                        errors.append(f"UndoReport unconfirmed is empty: {_short(js_u, 120)}")
                    elif lamp_id is not None and lamp_id not in unconf:
                        errors.append(f"UndoReport unconfirmed={unconf!r} missing lamp id {lamp_id}")
                    if len(rev) != 0:
                        errors.append(f"UndoReport reverted={rev!r} expected empty for unawaited Blood undo")
                elif len(rev) == 0:
                    errors.append(f"UndoReport reverted is empty: {_short(js_u, 120)}")
                elif lamp_id is not None and lamp_id not in rev:
                    errors.append(f"UndoReport reverted={rev!r} missing lamp id {lamp_id}")

            st_u2, _h, raw_u2, js_u2 = http_request(
                "POST",
                f"{base}/v1/requests/undo",
                token=ROOT_TOKEN,
                body={"undo_token": undo_token},
            )
            data["undo_replay_status"] = st_u2
            if st_u2 != 404:
                u2_txt = raw_u2.decode("utf-8", "replace")
                errors.append(f"undo replay status={st_u2}, expected 404 ({_short(u2_txt, 120)})")
            elif _error_code(js_u2) not in (None, "undo_expired_or_not_found"):
                errors.append(f"undo replay code={_error_code(js_u2)!r}")

        # 6. Unknown undo token -> 404
        st_uu, _h, raw_uu, js_uu = http_request(
            "POST",
            f"{base}/v1/requests/undo",
            token=ROOT_TOKEN,
            body={"undo_token": UNKNOWN_UUID},
        )
        uu_code = _error_code(js_uu)
        data["unknown_undo_status"] = st_uu
        data["unknown_undo_code"] = uu_code
        if st_uu != 404:
            uu_txt = raw_uu.decode("utf-8", "replace")
            errors.append(f"unknown undo token status={st_uu}, expected 404 ({_short(uu_txt, 120)})")
        elif uu_code != "undo_expired_or_not_found":
            errors.append(f"unknown undo token code={uu_code!r}, expected 'undo_expired_or_not_found'")

        # Restore lamp ON for subsequent tests
        _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": True})
        poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is True, timeout=3.0)

        return SideResult(
            ok=not errors,
            detail=f"unk={st_unk} preview={st_pv} receipt={undo_token is not None} unk_undo={st_uu}" if not errors else "; ".join(errors[:2]),
            data=data,
            errors=errors,
        )

    # T23_flow_ui_mgmt_schemas
    def t23() -> SideResult:
        errors: list[str] = []
        results_map: dict[str, dict[str, Any]] = {}
        flow_spec = {
            "id": "parity-t23-flow",
            "name": "Parity T23 Flow",
            "enabled": False,
            "trigger_route": {
                "filter": {
                    "target": {"kind": "exact_path", "value": LUTRON_PATH_GARAGE_OCC},
                    "schema": {"kind": "exact", "value": "occupancy@1"},
                }
            },
            "filter_predicates": [],
            "transform": {"kind": "identity"},
            "conditions": [],
            "emit_actions": [
                {
                    "kind": "emit_request",
                    "target_path": HUE_PATH_LAMP,
                    "schema": "switch@1",
                    "deadline_ms": 5000,
                    "payload_override": {"on": False},
                }
            ],
        }
        calls = [
            ("flow.list.request@1", {}, "flow.list.response@1"),
            ("flow.upsert.request@1", {"spec": flow_spec}, "flow.upsert.response@1"),
            ("scene.list.request@1", {}, "scene.list.response@1"),
            (
                "scene.capture.request@1",
                {
                    "id": "parity-t23-scene",
                    "name": "Parity T23 Scene",
                    "entries": [
                        {"target_path": HUE_PATH_LAMP, "schema": "switch@1", "payload": {"on": True}},
                    ],
                },
                "scene.capture.response@1",
            ),
            ("scene.activate.request@1", {"id": "parity-t23-scene"}, "scene.activate.response@1"),
            ("scene.remove.request@1", {"id": "parity-t23-scene"}, "scene.remove.response@1"),
        ]
        for req_schema, payload, expected_resp in calls:
            st, js, raw = _submit_request(base, "/adapters/flow", req_schema, payload)
            outcome = js.get("outcome") if isinstance(js, dict) else None
            out_schema = outcome.get("schema") if isinstance(outcome, dict) else None
            out_payload = outcome.get("payload") if isinstance(outcome, dict) else None
            ok_flag = out_payload.get("ok") if isinstance(out_payload, dict) else None
            results_map[req_schema] = {"status": st, "schema": out_schema, "ok": ok_flag}
            if st != 200:
                body_txt = raw.decode("utf-8", "replace")
                errors.append(f"{req_schema}: status={st} body={_short(body_txt, 120)}")
                continue
            if out_schema != expected_resp:
                errors.append(f"{req_schema}: response schema={out_schema!r}, expected {expected_resp!r}")
                continue
            if not isinstance(out_payload, dict) or ok_flag is not True:
                errors.append(f"{req_schema}: ok={ok_flag!r} payload={_short(out_payload, 120)}")
                continue
            if req_schema == "flow.list.request@1" and not isinstance(out_payload.get("flows"), list):
                errors.append("flow.list.response@1 missing flows list")
            elif req_schema == "flow.upsert.request@1" and out_payload.get("id") != "parity-t23-flow":
                errors.append(f"flow.upsert.response@1 id={out_payload.get('id')!r}")
            elif req_schema == "scene.list.request@1" and not isinstance(out_payload.get("scenes"), list):
                errors.append("scene.list.response@1 missing scenes list")
            elif req_schema == "scene.capture.request@1" and out_payload.get("id") != "parity-t23-scene":
                errors.append(f"scene.capture.response@1 id={out_payload.get('id')!r}")
            elif req_schema == "scene.activate.request@1" and out_payload.get("id") != "parity-t23-scene":
                errors.append(f"scene.activate.response@1 id={out_payload.get('id')!r}")
            elif req_schema == "scene.remove.request@1" and out_payload.get("removed") is not True:
                errors.append(f"scene.remove.response@1 removed={out_payload.get('removed')!r}")

        # Best-effort cleanup of the upserted flow
        _submit_request(base, "/adapters/flow", "flow.remove.request@1", {"id": "parity-t23-flow"})
        return SideResult(
            ok=not errors,
            detail="6/6 /adapters/flow mgmt schemas ok" if not errors else "; ".join(errors[:2]),
            data={"calls": results_map},
            errors=errors,
        )

    # T25_traits_and_snapshot_jpeg
    def t25() -> SideResult:
        errors: list[str] = []
        _, devs, _ = fetch_devices(base)
        lamp_id = _device_id(find_device(devs, HUE_PATH_LAMP))
        if not lamp_id:
            errors.append("missing Hue lamp device id")
            st_lamp = 0
            ct_lamp = ""
        else:
            st_lamp, hdrs_lamp, raw_lamp, _jl = http_request(
                "GET", f"{base}/v1/devices/{lamp_id}/snapshot", token=ROOT_TOKEN
            )
            ct_lamp = hdrs_lamp.get("content-type", "")
            if st_lamp != 404:
                lamp_txt = raw_lamp.decode("utf-8", "replace")
                errors.append(f"GET /v1/devices/{{lamp}}/snapshot status={st_lamp}, expected 404 (ct={ct_lamp!r}, body={_short(lamp_txt, 100)})")
            if "image/jpeg" in ct_lamp.lower():
                errors.append(f"non-camera snapshot returned image/jpeg content-type: {ct_lamp!r}")

        st_miss, _hm, raw_miss, _jm = http_request(
            "GET", f"{base}/v1/devices/{UNKNOWN_UUID}/snapshot", token=ROOT_TOKEN
        )
        if st_miss != 404:
            miss_txt = raw_miss.decode("utf-8", "replace")
            errors.append(f"GET missing device snapshot status={st_miss}, expected 404 ({_short(miss_txt, 100)})")

        st_s, _hs, raw_s, s_js = http_request("GET", f"{base}/v1/schemas", token=ROOT_TOKEN)
        present: set[str] = set()
        if st_s != 200 or not isinstance(s_js, dict) or not isinstance(s_js.get("schemas"), list):
            s_txt = raw_s.decode("utf-8", "replace")
            errors.append(f"GET /v1/schemas status={st_s} ({_short(s_txt, 120)})")
        else:
            for item in s_js["schemas"]:
                if isinstance(item, str):
                    present.add(item)
                elif isinstance(item, dict):
                    nm = item.get("name") or item.get("schema")
                    if isinstance(nm, str):
                        present.add(nm)
            expected = W17_REQUIRED_SCHEMAS if label == "blood" else W17_RUST_CORE_SCHEMAS
            missing = [s for s in expected if s not in present]
            if missing:
                errors.append(f"GET /v1/schemas missing: {missing}")

        present_w17 = sorted(s for s in W17_REQUIRED_SCHEMAS if s in present)
        return SideResult(
            ok=not errors,
            detail=f"snapshot=404/404, w17_schemas={len(present_w17)}/{len(W17_REQUIRED_SCHEMAS)}" if not errors else "; ".join(errors[:2]),
            data={
                "snapshot_lamp_status": st_lamp,
                "snapshot_missing_status": st_miss,
                "w17_schemas_present": present_w17,
            },
            errors=errors,
        )

    run_one("T11_cli_and_mcp", t11)
    run_one("T12_flow_toggle_and_hold", t12)
    run_one("T20_request_errors_preview_and_undo", t20)
    run_one("T23_flow_ui_mgmt_schemas", t23)
    run_one("T25_traits_and_snapshot_jpeg", t25)
    return results


def run_t10_vault_roundtrip(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    startup_timeout: float,
) -> TestOutcome:
    """T10: Rust creates vault.bin (Nest OAuth + HomeKit pairing) -> Blood boots/touches -> Rust boots cleanly."""
    rust_errors: list[str] = []
    blood_errors: list[str] = []
    diff_errors: list[str] = []
    data: dict[str, Any] = {}

    rt_root = tmp_root / "t10_vault_roundtrip"
    rust1_dir = rt_root / "rust1"
    blood_dir = rt_root / "blood"
    rust2_dir = rt_root / "rust2"

    try:
        # Step 1: Rust creates vault.bin with Nest OAuth + HomeKit pairing.
        r1_data = rust1_dir / "data"
        r1_cfg = rust1_dir / "wrath.toml"
        r1_port = pick_free_port()
        write_wrath_config(r1_cfg, r1_data, r1_port, pick_free_port(), sun, include_bridges=False)
        r1_env = base_env(rust1_dir)
        rc, out, err = run_cmd(
            [
                str(rust_wrathd),
                "--config",
                str(r1_cfg),
                "vault",
                "seal-oauth",
                "--adapter",
                "/adapters/nest",
                "--name",
                "nest_oauth",
                "--token-url",
                "https://oauth2.googleapis.com/token",
                "--allowed-host",
                "smartdevicemanagement.googleapis.com",
                "--allowed-host",
                "oauth2.googleapis.com",
                "--client-id",
                "parity-nest-client",
                "--client-secret-env",
                "TEST_NEST_CLIENT_SECRET",
                "--refresh-token-env",
                "TEST_NEST_REFRESH_TOKEN",
            ],
            env=r1_env,
            cwd=rust1_dir,
        )
        if rc != 0:
            rust_errors.append(f"rust1 seal-oauth failed (rc={rc}): {_short(err or out, 160)}")
            return TestOutcome("T10_vault_roundtrip_rust_blood_rust", False, False, False, rust_errors[0], "blocked", "skipped", rust_errors, blood_errors)

        r1_daemon = DaemonProcess("rust1", rust_wrathd, r1_cfg, r1_port, rust1_dir / "wrathd.log", r1_env)
        r1_pairing: dict[str, Any] = {}
        try:
            r1_daemon.start()
            ok, msg = r1_daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                rust_errors.append(f"rust1 start failed: {_short(msg, 200)}")
            else:
                st, _h, _r, js = http_request("GET", f"{r1_daemon.base_url}/v1/integrations/homekit/pairing", token=ROOT_TOKEN)
                if st == 200 and isinstance(js, dict):
                    r1_pairing = js
                else:
                    rust_errors.append(f"rust1 homekit pairing status={st}")
                time.sleep(0.3)
        finally:
            r1_daemon.stop()

        r1_vault = r1_data / "vault.bin"
        if not r1_vault.exists():
            rust_errors.append("rust1 did not leave vault.bin")
        else:
            data["r1_vault_sha256"] = _sha256_file(r1_vault)
            data["r1_vault_size"] = r1_vault.stat().st_size
        data["rust1_setup_uri"] = r1_pairing.get("setup_uri")

        if rust_errors:
            return TestOutcome("T10_vault_roundtrip_rust_blood_rust", False, False, False, "; ".join(rust_errors), "blocked", "rust1 failed", rust_errors, blood_errors, data)

        # Step 2: Boot Blood on a copy of Rust's vault.bin and stop cleanly.
        b_data = blood_dir / "data"
        b_cfg = blood_dir / "wrath.toml"
        b_port = pick_free_port()
        write_wrath_config(b_cfg, b_data, b_port, pick_free_port(), sun, include_bridges=False)
        copy_if_exists(r1_vault, b_data / "vault.bin", mode=0o600)
        b_env = base_env(blood_dir)
        b_daemon = DaemonProcess("blood_rt", blood_wrathd, b_cfg, b_port, blood_dir / "wrathd.log", b_env)
        try:
            b_daemon.start()
            ok, msg = b_daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                blood_errors.append(f"blood_rt start failed: {_short(msg, 200)}")
            else:
                st, _h, _r, js = http_request("GET", f"{b_daemon.base_url}/v1/integrations/homekit/pairing", token=ROOT_TOKEN)
                data["blood_pairing_status"] = st
                if st == 200 and isinstance(js, dict):
                    data["blood_setup_uri"] = js.get("setup_uri")
                time.sleep(0.5)
        finally:
            b_daemon.stop()

        b_log = b_daemon.read_log()
        b_err_matches = _find_vault_error_matches(b_log)
        data["blood_error_matches"] = b_err_matches
        if b_err_matches:
            blood_errors.append(f"blood_rt logs contain vault damage markers: {b_err_matches}")

        b_vault = b_data / "vault.bin"
        if not b_vault.exists():
            blood_errors.append("blood_rt removed or lost vault.bin")
        else:
            b_sha = _sha256_file(b_vault)
            data["b_vault_sha256"] = b_sha
            data["b_vault_size"] = b_vault.stat().st_size
            data["vault_written_by_blood"] = b_sha != data.get("r1_vault_sha256")

        # Step 3: Boot Rust again on Blood's vault.bin and inspect logs + integrations + vault list.
        r2_data = rust2_dir / "data"
        r2_cfg = rust2_dir / "wrath.toml"
        r2_port = pick_free_port()
        write_wrath_config(r2_cfg, r2_data, r2_port, pick_free_port(), sun, include_bridges=False)
        copy_if_exists(b_vault if b_vault.exists() else r1_vault, r2_data / "vault.bin", mode=0o600)
        r2_env = base_env(rust2_dir)

        rc_list, out_list, err_list = run_cmd([str(rust_wrathd), "--config", str(r2_cfg), "vault", "list"], env=r2_env, cwd=rust2_dir)
        data["rust2_vault_list_rc"] = rc_list
        if rc_list != 0:
            diff_errors.append(f"rust2 vault list failed (rc={rc_list}): {_short(err_list or out_list, 160)}")
        else:
            data["rust2_vault_list"] = _short(out_list, 400)

        r2_daemon = DaemonProcess("rust2", rust_wrathd, r2_cfg, r2_port, rust2_dir / "wrathd.log", r2_env)
        r2_log = ""
        try:
            r2_daemon.start()
            ok, msg = r2_daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                diff_errors.append(f"rust2 start failed on Blood vault.bin: {_short(msg, 200)}")
            else:
                st_i, _h, _r, int_js = http_request("GET", f"{r2_daemon.base_url}/v1/integrations", token=ROOT_TOKEN)
                non_running: list[str] = []
                if st_i == 200 and isinstance(int_js, dict) and isinstance(int_js.get("integrations"), list):
                    for item in int_js["integrations"]:
                        if isinstance(item, dict) and item.get("state") != "running":
                            non_running.append(f"{item.get('id')}={item.get('state')}")
                else:
                    diff_errors.append(f"rust2 /v1/integrations status={st_i}")
                if non_running:
                    diff_errors.append(f"rust2 integrations not running: {', '.join(non_running)}")

                st_p, _h, _r, p2 = http_request("GET", f"{r2_daemon.base_url}/v1/integrations/homekit/pairing", token=ROOT_TOKEN)
                data["rust2_pairing_status"] = st_p
                if st_p != 200 or not isinstance(p2, dict):
                    diff_errors.append(f"rust2 homekit pairing status={st_p}")
                else:
                    data["rust2_setup_uri"] = p2.get("setup_uri")
                    if r1_pairing.get("setup_code") and p2.get("setup_code") != r1_pairing.get("setup_code"):
                        diff_errors.append("rust2 setup_code changed after Blood roundtrip")
        finally:
            r2_log = r2_daemon.read_log()
            r2_daemon.stop()
            r2_log = r2_daemon.read_log()

        lower_log = r2_log.lower()
        found_patterns = [pat for pat in VAULT_ERROR_PATTERNS if pat in lower_log]
        data["rust2_error_matches"] = found_patterns
        if found_patterns:
            diff_errors.append(f"rust2 logs contain vault damage markers: {found_patterns}")

        rust_ok = not rust_errors
        blood_ok = not blood_errors
        diff_ok = rust_ok and blood_ok and not diff_errors
        return TestOutcome(
            test="T10_vault_roundtrip_rust_blood_rust",
            rust_ok=rust_ok,
            blood_ok=blood_ok,
            diff_ok=diff_ok,
            rust_detail="ok" if rust_ok else "; ".join(rust_errors[:2]),
            blood_detail="ok" if blood_ok else "; ".join(blood_errors[:2]),
            diff_detail="ok" if diff_ok else "; ".join(diff_errors[:2]),
            rust_errors=rust_errors,
            blood_errors=blood_errors + diff_errors,
            rust_data=data,
            blood_data={},
        )
    except Exception as exc:
        return TestOutcome(
            test="T10_vault_roundtrip_rust_blood_rust",
            rust_ok=False,
            blood_ok=False,
            diff_ok=False,
            rust_detail=f"exception: {exc}",
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            rust_errors=[str(exc)],
            blood_errors=[],
            rust_data=data,
        )


def run_t13_insteon_plm_actuate_and_poll(
    tmp_root: Path,
    blood_wrathd: Path,
    sun: MockSun,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T13: Insteon 2413S PLM poll + switch@1 + brightness@1 over a mock POSIX PTY.

    Neither Rust (crates/wrath-adapter-insteon/src/serial_port.rs) nor Blood
    (apps/wrathd/src/boot.blood + libs/wrath_hw/wrath_hw_shim.c) supports tcp://
    (ser2net) for [insteon].serial_port; Rust also explicitly rejects /dev/pts/* on
    Linux, while Blood opens any POSIX TTY via open()+termios. We therefore run Blood
    live against MockInsteonPlmPty and mark Rust skipped (no tcp:// in either daemon).
    """
    test_name = "T13_insteon_plm_actuate_and_poll"
    rust_note = "skip (neither Rust nor Blood supports tcp://; Rust rejects /dev/pts/*)"
    blood_errors: list[str] = []
    data: dict[str, Any] = {
        "transport": "pty (neither Rust nor Blood supports tcp://)",
        "dimmer_addr": INSTEON_DIMMER_ADDR_STR,
        "dimmer_path": INSTEON_DIMMER_PATH,
    }
    plm: MockInsteonPlmPty | None = None
    daemon: DaemonProcess | None = None
    try:
        try:
            plm = MockInsteonPlmPty(initial_levels={INSTEON_DIMMER_ADDR: 0x80}).start()
        except Exception as exc:
            return TestOutcome(
                test=test_name,
                rust_ok=True,
                blood_ok=False,
                diff_ok=False,
                rust_detail=rust_note,
                blood_detail=f"could not start MockInsteonPlmPty: {exc}",
                diff_detail="pty unavailable",
                blood_errors=[str(exc)],
                blood_data=data,
                rust_skipped=True,
            )

        data["pty_path"] = plm.slave_path
        b_dir = tmp_root / "t13_insteon_plm" / "blood"
        data_dir = b_dir / "data"
        cfg_path = b_dir / "wrath.toml"
        http_port = pick_free_port()
        hk_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=hk_port,
            sun=sun,
            include_bridges=False,
            insteon_serial_port=plm.slave_path,
            insteon_devices={INSTEON_DIMMER_ADDR_STR: INSTEON_DIMMER_PATH},
        )
        _write_insteon_catalog(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)

        env = base_env(b_dir)
        daemon = DaemonProcess("blood_t13", blood_wrathd, cfg_path, http_port, b_dir / "wrathd.log", env)
        daemon.start()
        ok, msg = daemon.wait_ready(timeout=startup_timeout)
        if not ok:
            blood_errors.append(f"blood_t13 start failed: {_short(msg, 220)}")
        else:
            base = daemon.base_url
            polled = poll_device(
                base,
                INSTEON_DIMMER_PATH,
                lambda d: "50%" in str(d.get("summary") or "") and device_is_on(d) is True,
                timeout=8.0,
            )
            data["initial_device"] = polled
            frames_hex = [f.hex() for f in plm.get_frames()]
            data["handshake_frames_hex"] = frames_hex[:12]
            if polled is None or "50%" not in str(polled.get("summary") or "") or device_is_on(polled) is not True:
                blood_errors.append(f"initial Insteon poll did not reflect 50% (got {_short(polled, 160)}, frames={frames_hex[:6]})")
            if "0260" not in frames_hex:
                blood_errors.append(f"PLM never received 0x02 0x60 IM Info request (frames={frames_hex[:6]})")
            if "0269" not in frames_hex:
                blood_errors.append(f"PLM never received 0x02 0x69 Get First ALL-Link request (frames={frames_hex[:6]})")
            status_prefix = (b"\x02\x62" + INSTEON_DIMMER_ADDR).hex()
            saw_status = any(len(h) == 16 and h.startswith(status_prefix) and h.endswith("1900") for h in frames_hex)
            if not saw_status:
                blood_errors.append(f"PLM never received 0x02 0x62 ... 0x19 0x00 status request (frames={frames_hex[:6]})")

            # Actuate OFF: switch@1 {"on": false} -> 0x02 0x62 <addr3> 0x0f 0x13 0x00
            plm.clear_writes()
            expected_off = b"\x02\x62" + INSTEON_DIMMER_ADDR + b"\x0f\x13\x00"
            st_off, js_off, raw_off = _submit_request(base, INSTEON_DIMMER_PATH, "switch@1", {"on": False})
            data["off_response"] = _check_request_response("insteon switch off", st_off, js_off, raw_off, blood_errors)
            got_off_wire = _wait_until(
                lambda: any(w == expected_off or (len(w) == 8 and w[:5] == b"\x02\x62" + INSTEON_DIMMER_ADDR and w[6:8] == b"\x13\x00") for w in plm.get_writes()),
                timeout=3.0,
            )
            off_writes_hex = [w.hex() for w in plm.get_writes()]
            data["off_writes_hex"] = off_writes_hex
            if not got_off_wire:
                blood_errors.append(f"missing PLM off frame {expected_off.hex()} (got {off_writes_hex})")
            elif expected_off not in plm.get_writes():
                blood_errors.append(f"PLM off frame flags mismatch: expected {expected_off.hex()} got {off_writes_hex}")

            dev_off = poll_device(
                base,
                INSTEON_DIMMER_PATH,
                lambda d: str(d.get("summary") or "") == "Off" and device_is_on(d) is False,
                timeout=4.0,
            )
            data["device_after_off"] = dev_off
            if dev_off is None or str(dev_off.get("summary") or "") != "Off" or device_is_on(dev_off) is not False:
                blood_errors.append(f"Insteon device did not reflect Off (got {_short(dev_off, 140)})")

            # Actuate brightness 0.4 -> 0x02 0x62 <addr3> 0x0f 0x11 0x66 (round(0.4*255)=102=0x66)
            plm.clear_writes()
            expected_dim = b"\x02\x62" + INSTEON_DIMMER_ADDR + b"\x0f\x11\x66"
            st_dim, js_dim, raw_dim = _submit_request(base, INSTEON_DIMMER_PATH, "brightness@1", {"level": 0.4})
            data["dim_response"] = _check_request_response("insteon brightness 0.4", st_dim, js_dim, raw_dim, blood_errors)
            got_dim_wire = _wait_until(
                lambda: any(w == expected_dim or (len(w) == 8 and w[:5] == b"\x02\x62" + INSTEON_DIMMER_ADDR and w[6:8] == b"\x11\x66") for w in plm.get_writes()),
                timeout=3.0,
            )
            dim_writes_hex = [w.hex() for w in plm.get_writes()]
            data["dim_writes_hex"] = dim_writes_hex
            if not got_dim_wire:
                blood_errors.append(f"missing PLM dim frame {expected_dim.hex()} (got {dim_writes_hex})")
            elif expected_dim not in plm.get_writes():
                blood_errors.append(f"PLM dim frame flags mismatch: expected {expected_dim.hex()} got {dim_writes_hex}")

            dev_dim = poll_device(
                base,
                INSTEON_DIMMER_PATH,
                lambda d: str(d.get("summary") or "") == "On, 40%" and device_is_on(d) is True,
                timeout=4.0,
            )
            data["device_after_dim"] = dev_dim
            if dev_dim is None or str(dev_dim.get("summary") or "") != "On, 40%" or device_is_on(dev_dim) is not True:
                blood_errors.append(f"Insteon device did not reflect 'On, 40%' (got {_short(dev_dim, 140)})")

        blood_ok = not blood_errors
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail="pty poll 50% -> Off (13 00) -> On, 40% (11 66)" if blood_ok else "; ".join(blood_errors[:2]),
            diff_detail="ok (blood-only; no tcp://)" if blood_ok else "; ".join(blood_errors[:2]),
            blood_errors=blood_errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )
    finally:
        if daemon is not None:
            daemon.stop()
        if plm is not None:
            plm.stop()


def run_t14_persistence_across_restart(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    lutron: MockLutronServer,
    certs: TestCerts,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T14: Room create, device rename, and room move survive SIGTERM + restart on both Rust and Blood."""
    test_name = "T14_persistence_across_restart"

    def run_side(label: str, binary: Path) -> SideResult:
        errors: list[str] = []
        side_data: dict[str, Any] = {}
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        time.sleep(0.1)

        side_dir = tmp_root / "t14_persistence" / label
        data_dir = side_dir / "data"
        cfg_path = side_dir / "wrath.toml"
        http_port1 = pick_free_port()
        hk_port1 = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port1,
            hk_port=hk_port1,
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)
        env = base_env(side_dir)

        room_id = "patio"
        d1 = DaemonProcess(f"{label}_t14_1", binary, cfg_path, http_port1, side_dir / "wrathd_1.log", env)
        try:
            d1.start()
            ok, msg = d1.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"initial start failed: {_short(msg, 180)}")
                return SideResult(ok=False, detail=errors[0], data=side_data, errors=errors)
            d1.wait_discovery(min_devices=5, timeout=10.0)
            base1 = d1.base_url

            _, devs1, _ = fetch_devices(base1)
            target = find_device(devs1, HUE_PATH_LAMP)
            if target is None or not target.get("id"):
                errors.append(f"target device {HUE_PATH_LAMP} not found before restart")
                return SideResult(ok=False, detail=errors[0], data=side_data, errors=errors)
            dev_id = str(target["id"])

            st_c, _h, _r, made = http_request("POST", f"{base1}/v1/rooms", token=ROOT_TOKEN, body={"name": "Patio"})
            if st_c not in (200, 201) or not isinstance(made, dict):
                errors.append(f"POST /v1/rooms Patio status={st_c} body={_short(made, 120)}")
            else:
                room_id = str((made.get("room") or {}).get("id") or "patio")
            side_data["room_id"] = room_id

            st_rn, _h, _r, renamed = http_request(
                "PATCH",
                f"{base1}/v1/devices/{dev_id}",
                token=ROOT_TOKEN,
                body={"name": "Patio Reading Lamp"},
            )
            if st_rn != 200:
                errors.append(f"PATCH /v1/devices/{dev_id} status={st_rn} body={_short(renamed, 120)}")

            st_mv, _h, _r, moved = http_request(
                "PUT",
                f"{base1}/v1/devices/{dev_id}/room",
                token=ROOT_TOKEN,
                body={"room": room_id},
            )
            if st_mv != 200:
                errors.append(f"PUT /v1/devices/{dev_id}/room status={st_mv} body={_short(moved, 120)}")

            before_dev = poll_device(
                base1,
                HUE_PATH_LAMP,
                lambda d: d.get("name") == "Patio Reading Lamp" and d.get("room") == "Patio",
                timeout=4.0,
            )
            side_data["before_name"] = before_dev.get("name") if before_dev else None
            side_data["before_room"] = before_dev.get("room") if before_dev else None
            if before_dev is None or before_dev.get("name") != "Patio Reading Lamp" or before_dev.get("room") != "Patio":
                errors.append(f"pre-restart device mismatch: {_short(before_dev, 140)}")

            clean_exit, sig_rc = d1.stop_sigterm(timeout=8.0)
            side_data["sigterm_clean"] = clean_exit
            side_data["sigterm_rc"] = sig_rc
            if not clean_exit:
                errors.append("daemon did not exit cleanly on SIGTERM within 8s")
        finally:
            d1.stop()

        if errors:
            return SideResult(ok=False, detail="; ".join(errors[:2]), data=side_data, errors=errors)

        # Restart on the exact same data_dir (only binding fresh local TCP ports in wrath.toml).
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        time.sleep(0.2)
        http_port2 = pick_free_port()
        hk_port2 = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port2,
            hk_port=hk_port2,
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
        )

        d2 = DaemonProcess(f"{label}_t14_2", binary, cfg_path, http_port2, side_dir / "wrathd_2.log", env)
        try:
            d2.start()
            ok, msg = d2.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"restart failed: {_short(msg, 180)}")
                return SideResult(ok=False, detail=errors[0], data=side_data, errors=errors)
            d2.wait_discovery(min_devices=5, timeout=10.0)
            base2 = d2.base_url

            st_rm, _h, _r, rooms_js = http_request("GET", f"{base2}/v1/rooms", token=ROOT_TOKEN)
            room_names: list[str] = []
            patio_present = False
            if st_rm == 200 and isinstance(rooms_js, dict) and isinstance(rooms_js.get("rooms"), list):
                for rm in rooms_js["rooms"]:
                    if isinstance(rm, dict):
                        rname = str(rm.get("name") or "")
                        room_names.append(rname)
                        if rname == "Patio" or rm.get("id") == room_id:
                            patio_present = True
            else:
                errors.append(f"GET /v1/rooms after restart status={st_rm}")
            side_data["rooms_after"] = sorted(room_names)
            side_data["patio_present"] = patio_present
            if not patio_present:
                errors.append(f"room 'Patio' did not survive restart (rooms={sorted(room_names)})")

            after_dev = poll_device(
                base2,
                HUE_PATH_LAMP,
                lambda d: d.get("name") == "Patio Reading Lamp" and d.get("room") == "Patio",
                timeout=4.0,
            )
            after_name = after_dev.get("name") if after_dev else None
            after_room = after_dev.get("room") if after_dev else None
            side_data["after_name"] = after_name
            side_data["after_room"] = after_room
            if after_name != "Patio Reading Lamp":
                errors.append(f"device name did not survive restart: got {after_name!r}")
            if after_room != "Patio":
                errors.append(f"device room did not survive restart: got {after_room!r}")
        finally:
            d2.stop()

        return SideResult(
            ok=not errors,
            detail="Patio + Patio Reading Lamp persisted" if not errors else "; ".join(errors[:2]),
            data=side_data,
            errors=errors,
        )

    try:
        r_res = run_side("rust", rust_wrathd)
        b_res = run_side("blood", blood_wrathd)
        diffs: list[str] = []
        for fld in ("patio_present", "after_name", "after_room"):
            if r_res.data.get(fld) != b_res.data.get(fld):
                diffs.append(f"{fld}: rust={r_res.data.get(fld)!r} blood={b_res.data.get(fld)!r}")
        diff_ok = not diffs and r_res.ok and b_res.ok
        diff_detail = "match" if diff_ok else ("; ".join(diffs) if diffs else "side failure")
        return TestOutcome(
            test=test_name,
            rust_ok=r_res.ok,
            blood_ok=b_res.ok,
            diff_ok=diff_ok,
            rust_detail=r_res.detail,
            blood_detail=b_res.detail,
            diff_detail=diff_detail,
            rust_errors=r_res.errors,
            blood_errors=b_res.errors,
            rust_data=r_res.data,
            blood_data=b_res.data,
        )
    except Exception as exc:
        return TestOutcome(
            test=test_name,
            rust_ok=False,
            blood_ok=False,
            diff_ok=False,
            rust_detail=f"exception: {exc}",
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            rust_errors=[str(exc)],
            blood_errors=[],
        )


def run_t15_vault_write_roundtrip_strict(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    lutron: MockLutronServer,
    certs: TestCerts,
    startup_timeout: float,
) -> TestOutcome:
    """T15: Strict Rust -> Blood (verified vault.bin write via HomeKit c# bump) -> Rust roundtrip.

    Unlike T10 (which boots without bridges), T15 proves Blood actually rewrites vault.bin
    (SHA-256 changes after HomeKit sync discovers bridged devices / temp light add-remove),
    and confirms both the Rust PersistedOAuthBundle (__oauth_bundle:nest_oauth + nest_oauth)
    and HomeKit homekit-bridge-pairings survive with 0 damage markers in Blood or Rust logs.
    """
    test_name = "T15_vault_write_roundtrip_strict"
    rust_errors: list[str] = []
    blood_errors: list[str] = []
    diff_errors: list[str] = []
    data: dict[str, Any] = {}

    rt_root = tmp_root / "t15_vault_write_strict"
    rust1_dir = rt_root / "rust1"
    blood_dir = rt_root / "blood"
    rust2_dir = rt_root / "rust2"

    required_blood_entries = {
        ("/adapters/nest", "__oauth_bundle:nest_oauth"),
        ("/adapters/nest", "nest_oauth"),
        ("/adapters/homekit", "homekit-bridge-pairings"),
    }
    # Rust `vault list` intentionally filters out internal `__oauth_bundle:*` entries in store.rs.
    required_rust_entries = {
        ("/adapters/nest", "nest_oauth"),
        ("/adapters/homekit", "homekit-bridge-pairings"),
    }

    temp_light_added = False
    try:
        # Step 1: Rust 1 seeds vault.bin with Nest OAuth bundle + HomeKit bridge pairings (no bridges yet).
        r1_data = rust1_dir / "data"
        r1_cfg = rust1_dir / "wrath.toml"
        r1_port = pick_free_port()
        write_wrath_config(r1_cfg, r1_data, r1_port, pick_free_port(), sun, include_bridges=False)
        r1_env = base_env(rust1_dir)
        rc, out, err = _seal_nest_oauth(rust_wrathd, r1_cfg, r1_env, rust1_dir)
        if rc != 0:
            rust_errors.append(f"rust1 seal-oauth failed (rc={rc}): {_short(err or out, 160)}")
            return TestOutcome(test_name, False, False, False, rust_errors[0], "blocked", "skipped", rust_errors, blood_errors, data)

        r1_daemon = DaemonProcess("rust1_t15", rust_wrathd, r1_cfg, r1_port, rust1_dir / "wrathd.log", r1_env)
        r1_pairing: dict[str, Any] = {}
        try:
            r1_daemon.start()
            ok, msg = r1_daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                rust_errors.append(f"rust1 start failed: {_short(msg, 200)}")
            else:
                st, _h, _r, js = http_request("GET", f"{r1_daemon.base_url}/v1/integrations/homekit/pairing", token=ROOT_TOKEN)
                if st == 200 and isinstance(js, dict):
                    r1_pairing = js
                else:
                    rust_errors.append(f"rust1 homekit pairing status={st}")
                time.sleep(0.3)
        finally:
            r1_daemon.stop()

        r1_vault = r1_data / "vault.bin"
        if not r1_vault.exists():
            rust_errors.append("rust1 did not create vault.bin")
            return TestOutcome(test_name, False, False, False, "; ".join(rust_errors), "blocked", "rust1 failed", rust_errors, blood_errors, data)

        r1_sha = _sha256_file(r1_vault)
        r1_stat = r1_vault.stat()
        data["r1_sha256"] = r1_sha
        data["r1_size"] = r1_stat.st_size
        data["r1_setup_uri"] = r1_pairing.get("setup_uri")

        rc_rl1, out_rl1, err_rl1 = run_cmd([str(rust_wrathd), "--config", str(r1_cfg), "vault", "list"], env=r1_env, cwd=rust1_dir)
        if rc_rl1 != 0:
            rust_errors.append(f"rust1 vault list failed (rc={rc_rl1}): {_short(err_rl1 or out_rl1, 140)}")
        else:
            r1_entries, parse_err = _parse_vault_list(out_rl1)
            if parse_err:
                rust_errors.append(f"rust1 {parse_err}")
            else:
                missing_r1 = sorted(required_rust_entries - r1_entries)
                if missing_r1:
                    rust_errors.append(f"rust1 vault missing entries: {missing_r1}")

        if rust_errors:
            return TestOutcome(test_name, False, False, False, "; ".join(rust_errors[:2]), "blocked", "rust1 failed", rust_errors, blood_errors, data)

        # Verify raw vault (including __oauth_bundle:nest_oauth) via read-only Blood vault list before booting Blood.
        rc_bl0, out_bl0, err_bl0 = run_cmd([str(blood_wrathd), "--config", str(r1_cfg), "vault", "list"], env=r1_env, cwd=rust1_dir)
        if rc_bl0 != 0:
            blood_errors.append(f"blood pre-boot vault list failed (rc={rc_bl0}): {_short(err_bl0 or out_bl0, 140)}")
        else:
            pre_entries, parse_err = _parse_vault_list(out_bl0)
            data["pre_boot_entries"] = sorted(f"{a}::{n}" for a, n in pre_entries)
            if parse_err:
                blood_errors.append(f"blood pre-boot {parse_err}")
            else:
                missing_pre = sorted(required_blood_entries - pre_entries)
                if missing_pre:
                    rust_errors.append(f"seed vault missing raw entries: {missing_pre}")

        # Step 2: Boot Blood on a copy of Rust's vault.bin WITH live mock bridges so HomeKit c# bumps & writes vault.bin.
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        time.sleep(0.1)

        b_data = blood_dir / "data"
        b_cfg = blood_dir / "wrath.toml"
        b_port = pick_free_port()
        write_wrath_config(
            cfg_path=b_cfg,
            data_dir=b_data,
            http_port=b_port,
            hk_port=pick_free_port(),
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
        )
        write_rooms_toml(b_data)
        write_hue_paths(b_data)
        b_vault = b_data / "vault.bin"
        copy_if_exists(r1_vault, b_vault, mode=0o600)
        b_env = base_env(blood_dir)

        b_daemon = DaemonProcess("blood_t15", blood_wrathd, b_cfg, b_port, blood_dir / "wrathd.log", b_env)
        try:
            b_daemon.start()
            ok, msg = b_daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                blood_errors.append(f"blood_t15 start failed: {_short(msg, 200)}")
            else:
                b_daemon.wait_discovery(min_devices=5, timeout=10.0)
                st, _h, _r, js = http_request("GET", f"{b_daemon.base_url}/v1/integrations/homekit/pairing", token=ROOT_TOKEN)
                data["blood_pairing_status"] = st
                if st == 200 and isinstance(js, dict):
                    data["blood_setup_uri"] = js.get("setup_uri")

                # DM_HAP_SYNC_INTERVAL_NS is 5s; wait for initial bridge-catalog sync to persist vault.bin.
                def _vault_changed() -> bool:
                    return b_vault.exists() and _sha256_file(b_vault) != r1_sha

                used_temp_light = False
                changed = _wait_until(_vault_changed, timeout=7.5, interval=0.25)
                if not changed:
                    hue.add_temp_light()
                    temp_light_added = True
                    used_temp_light = True
                    changed = _wait_until(_vault_changed, timeout=7.0, interval=0.25)
                if not changed and temp_light_added:
                    hue.remove_temp_light()
                    temp_light_added = False
                    changed = _wait_until(_vault_changed, timeout=7.0, interval=0.25)
                data["temp_light_triggered"] = used_temp_light
        finally:
            b_daemon.stop()
            if temp_light_added:
                hue.remove_temp_light()
                temp_light_added = False

        b_log = b_daemon.read_log()
        b_err_matches = _find_vault_error_matches(b_log)
        data["blood_error_matches"] = b_err_matches
        if b_err_matches:
            blood_errors.append(f"blood_t15 logs contain vault damage markers: {b_err_matches}")

        if not b_vault.exists():
            blood_errors.append("blood_t15 removed or lost vault.bin")
            return TestOutcome(test_name, not rust_errors, False, False, "ok" if not rust_errors else "; ".join(rust_errors[:2]), "; ".join(blood_errors[:2]), "vault missing", rust_errors, blood_errors, data)

        b_sha = _sha256_file(b_vault)
        b_stat = b_vault.stat()
        data["b_sha256"] = b_sha
        data["b_size"] = b_stat.st_size
        data["vault_written_by_blood"] = b_sha != r1_sha
        data["vault_mtime_changed"] = b_stat.st_mtime_ns != r1_stat.st_mtime_ns
        if b_sha == r1_sha:
            blood_errors.append("Blood did not rewrite vault.bin (SHA-256 unchanged after HomeKit sync + mock light churn)")

        rc_bl1, out_bl1, err_bl1 = run_cmd([str(blood_wrathd), "--config", str(b_cfg), "vault", "list"], env=b_env, cwd=blood_dir)
        if rc_bl1 != 0:
            blood_errors.append(f"blood post-write vault list failed (rc={rc_bl1}): {_short(err_bl1 or out_bl1, 140)}")
        else:
            b_entries, parse_err = _parse_vault_list(out_bl1)
            data["blood_post_entries"] = sorted(f"{a}::{n}" for a, n in b_entries)
            if parse_err:
                blood_errors.append(f"blood post-write {parse_err}")
            else:
                missing_b = sorted(required_blood_entries - b_entries)
                if missing_b:
                    blood_errors.append(f"blood vault missing entries after write: {missing_b}")

        # Step 3: Rust 2 reads back Blood's rewritten vault.bin and boots cleanly.
        r2_data = rust2_dir / "data"
        r2_cfg = rust2_dir / "wrath.toml"
        r2_port = pick_free_port()
        write_wrath_config(r2_cfg, r2_data, r2_port, pick_free_port(), sun, include_bridges=False)
        r2_vault = r2_data / "vault.bin"
        copy_if_exists(b_vault, r2_vault, mode=0o600)
        r2_env = base_env(rust2_dir)

        rc_rl2, out_rl2, err_rl2 = run_cmd([str(rust_wrathd), "--config", str(r2_cfg), "vault", "list"], env=r2_env, cwd=rust2_dir)
        data["rust2_vault_list_rc"] = rc_rl2
        if rc_rl2 != 0:
            diff_errors.append(f"rust2 vault list failed (rc={rc_rl2}): {_short(err_rl2 or out_rl2, 160)}")
        else:
            r2_entries, parse_err = _parse_vault_list(out_rl2)
            data["rust2_vault_entries"] = sorted(f"{a}::{n}" for a, n in r2_entries)
            if parse_err:
                diff_errors.append(f"rust2 {parse_err}")
            else:
                missing_r2 = sorted(required_rust_entries - r2_entries)
                if missing_r2:
                    diff_errors.append(f"rust2 vault missing entries after Blood write: {missing_r2}")

        r2_daemon = DaemonProcess("rust2_t15", rust_wrathd, r2_cfg, r2_port, rust2_dir / "wrathd.log", r2_env)
        try:
            r2_daemon.start()
            ok, msg = r2_daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                diff_errors.append(f"rust2 start failed on Blood-written vault.bin: {_short(msg, 200)}")
            else:
                st_i, _h, _r, int_js = http_request("GET", f"{r2_daemon.base_url}/v1/integrations", token=ROOT_TOKEN)
                non_running: list[str] = []
                if st_i == 200 and isinstance(int_js, dict) and isinstance(int_js.get("integrations"), list):
                    for item in int_js["integrations"]:
                        if isinstance(item, dict) and item.get("state") != "running":
                            non_running.append(f"{item.get('id')}={item.get('state')}")
                else:
                    diff_errors.append(f"rust2 /v1/integrations status={st_i}")
                if non_running:
                    diff_errors.append(f"rust2 integrations not running: {', '.join(non_running)}")

                st_p, _h, _r, p2 = http_request("GET", f"{r2_daemon.base_url}/v1/integrations/homekit/pairing", token=ROOT_TOKEN)
                data["rust2_pairing_status"] = st_p
                if st_p != 200 or not isinstance(p2, dict):
                    diff_errors.append(f"rust2 homekit pairing status={st_p}")
                else:
                    data["rust2_setup_uri"] = p2.get("setup_uri")
                    if r1_pairing.get("setup_code") and p2.get("setup_code") != r1_pairing.get("setup_code"):
                        diff_errors.append("rust2 setup_code changed after Blood write")
                    if r1_pairing.get("setup_uri") and p2.get("setup_uri") != r1_pairing.get("setup_uri"):
                        diff_errors.append("rust2 setup_uri changed after Blood write")
        finally:
            r2_daemon.stop()

        r2_log = r2_daemon.read_log()
        r2_err_matches = _find_vault_error_matches(r2_log)
        data["rust2_error_matches"] = r2_err_matches
        if r2_err_matches:
            diff_errors.append(f"rust2 logs contain vault damage markers: {r2_err_matches}")

        # Confirm raw __oauth_bundle:nest_oauth + nest_oauth + homekit-bridge-pairings also survived Rust 2.
        rc_bl2, out_bl2, err_bl2 = run_cmd([str(blood_wrathd), "--config", str(r2_cfg), "vault", "list"], env=r2_env, cwd=rust2_dir)
        if rc_bl2 != 0:
            diff_errors.append(f"post-rust2 raw vault list failed (rc={rc_bl2}): {_short(err_bl2 or out_bl2, 140)}")
        else:
            r2_raw_entries, parse_err = _parse_vault_list(out_bl2)
            data["rust2_raw_entries"] = sorted(f"{a}::{n}" for a, n in r2_raw_entries)
            if parse_err:
                diff_errors.append(f"post-rust2 raw {parse_err}")
            else:
                missing_raw = sorted(required_blood_entries - r2_raw_entries)
                if missing_raw:
                    diff_errors.append(f"post-rust2 vault missing raw entries: {missing_raw}")

        rust_ok = not rust_errors
        blood_ok = not blood_errors
        diff_ok = rust_ok and blood_ok and not diff_errors
        return TestOutcome(
            test=test_name,
            rust_ok=rust_ok,
            blood_ok=blood_ok,
            diff_ok=diff_ok,
            rust_detail="ok (3 records survived)" if rust_ok else "; ".join(rust_errors[:2]),
            blood_detail=f"rewrote vault.bin ({r1_sha[:8]}->{b_sha[:8]})" if blood_ok else "; ".join(blood_errors[:2]),
            diff_detail="ok (0 damage markers)" if diff_ok else "; ".join(diff_errors[:2]),
            rust_errors=rust_errors,
            blood_errors=blood_errors + diff_errors,
            rust_data=data,
            blood_data={},
        )
    except Exception as exc:
        if temp_light_added:
            hue.remove_temp_light()
        return TestOutcome(
            test=test_name,
            rust_ok=False,
            blood_ok=False,
            diff_ok=False,
            rust_detail=f"exception: {exc}",
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            rust_errors=[str(exc)],
            blood_errors=[],
            rust_data=data,
        )


def run_t16_shadow_mode_blocks_writes(
    tmp_root: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    lutron: MockLutronServer,
    certs: TestCerts,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T16: Blood `wrathd --shadow` suppresses Hue PUTs, Lutron CreateRequests, and vault.bin writes."""
    test_name = "T16_shadow_mode_blocks_writes"
    rust_note = "skip (Rust wrathd has no --shadow mode)"
    errors: list[str] = []
    data: dict[str, Any] = {}
    daemon: DaemonProcess | None = None

    try:
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        time.sleep(0.1)

        b_dir = tmp_root / "t16_shadow" / "blood"
        data_dir = b_dir / "data"
        cfg_path = b_dir / "wrath.toml"
        http_port = pick_free_port()
        hk_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=hk_port,
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        vault_dst = data_dir / "vault.bin"
        copy_if_exists(seed_vault, vault_dst, mode=0o600)
        copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)
        before_sha = _sha256_file(vault_dst)
        data["vault_sha256_before"] = before_sha

        env = base_env(b_dir)
        daemon = DaemonProcess(
            "blood_t16_shadow",
            blood_wrathd,
            cfg_path,
            http_port,
            b_dir / "wrathd.log",
            env,
            extra_args=["--shadow"],
        )
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"blood shadow start failed: {_short(msg, 200)}")
            else:
                daemon.wait_discovery(min_devices=5, timeout=10.0)
                hue.clear_writes()
                lutron.clear_writes()

                st_h, _jh, _rh = _submit_request(daemon.base_url, HUE_PATH_LAMP, "switch@1", {"on": False})
                st_l, _jl, _rl = _submit_request(daemon.base_url, LUTRON_PATH_SINK, "switch@1", {"on": False})
                data["hue_req_status"] = st_h
                data["lutron_req_status"] = st_l
                if st_h == 0:
                    errors.append("Hue request failed to reach shadow daemon")
                if st_l == 0:
                    errors.append("Lutron request failed to reach shadow daemon")

                time.sleep(1.0)
                hue_puts = [
                    {"method": m, "path": p, "body": b}
                    for (m, p, _hdrs, b) in hue.get_writes()
                    if str(m).upper() == "PUT"
                ]
                lutron_creates = [
                    m for m in lutron.get_writes() if m.get("CommuniqueType") == "CreateRequest"
                ]
                data["hue_put_count"] = len(hue_puts)
                data["lutron_create_count"] = len(lutron_creates)
                if hue_puts:
                    errors.append(f"shadow mode leaked {len(hue_puts)} Hue PUT(s): {_short(hue_puts[:2], 140)}")
                if lutron_creates:
                    errors.append(f"shadow mode leaked {len(lutron_creates)} Lutron CreateRequest(s): {_short(lutron_creates[:2], 140)}")
        finally:
            daemon.stop()

        if not vault_dst.exists():
            errors.append("shadow mode removed vault.bin")
        else:
            after_sha = _sha256_file(vault_dst)
            data["vault_sha256_after"] = after_sha
            if after_sha != before_sha:
                errors.append(f"shadow mode modified vault.bin ({before_sha[:10]} -> {after_sha[:10]})")

        blood_ok = not errors
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail="0 Hue PUT, 0 Lutron CreateRequest, vault SHA-256 unchanged" if blood_ok else "; ".join(errors[:2]),
            diff_detail="ok (blood-only)" if blood_ok else "; ".join(errors[:2]),
            blood_errors=errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        if daemon is not None:
            daemon.stop()
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )


def run_t17_flow_hold_and_scene_activate(
    tmp_root: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    lutron: MockLutronServer,
    certs: TestCerts,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T17: Seed Blood with state-import.json (Movie Time scene + 2s hold routine) and verify both."""
    test_name = "T17_flow_hold_and_scene_activate"
    rust_note = "skip (Rust has no state-import.json or /v1/scenes REST)"
    errors: list[str] = []
    data: dict[str, Any] = {}
    daemon: DaemonProcess | None = None

    try:
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        # Start garage occupied so the 2s unoccupied hold does not arm before we test it.
        lutron.set_occupancy("2", "Occupied", broadcast=False)
        time.sleep(0.1)

        b_dir = tmp_root / "t17_flow_hold_scene" / "blood"
        data_dir = b_dir / "data"
        cfg_path = b_dir / "wrath.toml"
        http_port = pick_free_port()
        hk_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=hk_port,
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        # Omit seed state.db so Blood exercises the state-import.json fallback.

        scene_def = {
            "id": "scene-1",
            "name": "Movie Time",
            "entries": [
                {"target_path": HUE_PATH_LAMP, "schema": "switch@1", "payload": {"on": False}},
                {"target_path": LUTRON_PATH_SINK, "schema": "switch@1", "payload": {"on": False}},
            ],
        }
        flow_def = {
            "id": "flow-garage-off-hold",
            "name": "Garage lamp - Off after 2s unoccupied",
            "enabled": True,
            "trigger_route": {
                "filter": {
                    "target": {"kind": "exact_path", "value": LUTRON_PATH_GARAGE_OCC},
                    "schema": {"kind": "exact", "value": "occupancy@1"},
                }
            },
            "filter_predicates": [],
            "transform": {
                "kind": "hold",
                "predicate": {"op": "field_equals", "pointer": "occupied", "value": False},
                "duration_ms": 2000,
                "retrigger": False,
            },
            "conditions": [],
            "emit_actions": [
                {
                    "kind": "emit_request",
                    "target_path": HUE_PATH_LAMP,
                    "schema": "switch@1",
                    "deadline_ms": 5000,
                    "payload_override": {"on": False},
                }
            ],
        }
        state_import = {
            "flows_json": [json.dumps(flow_def, separators=(",", ":"))],
            "scenes_json": [json.dumps(scene_def, separators=(",", ":"))],
            "thing_identities": [],
            "principals": [],
            "energy_daily": [],
        }
        import_path = data_dir / "state-import.json"
        import_path.write_text(json.dumps(state_import, indent=2) + "\n", encoding="utf-8")
        os.chmod(import_path, 0o600)

        env = base_env(b_dir)
        daemon = DaemonProcess("blood_t17", blood_wrathd, cfg_path, http_port, b_dir / "wrathd.log", env)
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"blood_t17 start failed: {_short(msg, 200)}")
            else:
                daemon.wait_discovery(min_devices=5, timeout=10.0)
                base = daemon.base_url

                st_sc, _h, _r, sc_js = http_request("GET", f"{base}/v1/scenes", token=ROOT_TOKEN)
                scenes = sc_js.get("scenes") if isinstance(sc_js, dict) else None
                has_scene = isinstance(scenes, list) and any(
                    isinstance(s, dict) and s.get("id") == "scene-1" and s.get("name") == "Movie Time"
                    for s in scenes
                )
                data["scenes_status"] = st_sc
                data["has_movie_time"] = has_scene
                if st_sc != 200 or not has_scene:
                    errors.append(f"GET /v1/scenes missing 'Movie Time' (status={st_sc}, body={_short(sc_js, 140)})")

                st_rt, _h, _r, rt_js = http_request("GET", f"{base}/v1/routines", token=ROOT_TOKEN)
                routines = rt_js.get("routines") if isinstance(rt_js, dict) else None
                has_routine = isinstance(routines, list) and any(
                    isinstance(r, dict) and r.get("id") == "flow-garage-off-hold"
                    for r in routines
                )
                data["routines_status"] = st_rt
                data["has_hold_routine"] = has_routine
                if st_rt != 200 or not has_routine:
                    errors.append(f"GET /v1/routines missing 'flow-garage-off-hold' (status={st_rt}, body={_short(rt_js, 140)})")

                # 1. Activate scene-1 and assert both Hue lamp and Lutron switch receive OFF writes.
                hue.clear_writes()
                lutron.clear_writes()
                st_act, _h, raw_act, act_js = http_request(
                    "POST",
                    f"{base}/v1/scenes/scene-1/activate",
                    token=ROOT_TOKEN,
                    body=b"",
                )
                data["activate_status"] = st_act
                data["activate_body"] = act_js
                if st_act != 200 or not isinstance(act_js, dict) or act_js.get("activated") is not True:
                    errors.append(f"POST /v1/scenes/scene-1/activate status={st_act} body={_short(raw_act.decode('utf-8', 'replace'), 140)}")

                scene_hue_ok = _wait_until(lambda: _has_hue_lamp_off_put(hue.get_writes()), timeout=4.0)
                scene_lutron_ok = _wait_until(lambda: _has_lutron_zone_off(lutron.get_writes()), timeout=4.0)
                data["scene_hue_off"] = scene_hue_ok
                data["scene_lutron_off"] = scene_lutron_ok
                if not scene_hue_ok:
                    errors.append("scene-1 activate did not emit Hue lamp OFF PUT")
                if not scene_lutron_ok:
                    errors.append("scene-1 activate did not emit Lutron sink switch OFF CreateRequest")

                # 2. Verify 2s hold routine fires after garage occupancy transitions to Unoccupied.
                st_on, _jon, _ron = _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": True})
                if st_on != 200:
                    errors.append(f"failed to turn Hue lamp back ON before hold check (status={st_on})")
                poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is True, timeout=3.0)

                hue.clear_writes()
                lutron.set_occupancy("2", "Unoccupied", broadcast=True)
                time.sleep(0.5)
                fired_early = _has_hue_lamp_off_put(hue.get_writes())
                data["hold_fired_early"] = fired_early
                if fired_early:
                    errors.append("2s hold routine fired prematurely within 0.5s")

                # Wait up to 5.5s (2s hold + up to 1s DM_FLOW_HOLD_TICK_NS + delivery).
                hold_fired = _wait_until(lambda: _has_hue_lamp_off_put(hue.get_writes()), timeout=5.5)
                data["hold_fired"] = hold_fired
                if not hold_fired:
                    errors.append("2s hold routine did not emit Hue lamp OFF PUT after garage became unoccupied")
        finally:
            daemon.stop()

        blood_ok = not errors
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail="scene-1 OFF (Hue+Lutron) + 2s hold routine fired" if blood_ok else "; ".join(errors[:2]),
            diff_detail="ok (blood-only)" if blood_ok else "; ".join(errors[:2]),
            blood_errors=errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        if daemon is not None:
            daemon.stop()
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )


def _build_minimal_vault_config(cfg_path: Path, data_dir: Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "[daemon]",
        f'bus_id = "{BUS_ID}"',
        f'bind_addr = "127.0.0.1:{pick_free_port()}"',
        f'data_dir = "{data_dir}"',
        f'state_db = "{data_dir / "state.db"}"',
        'root_token = "${WRATH_ROOT_TOKEN}"',
        "",
        "[vault]",
        "enabled = true",
        f'path = "{data_dir / "vault.bin"}"',
        'passphrase = "${WRATH_VAULT_PASSPHRASE}"',
        "",
    ]
    cfg_path.write_text("\n".join(lines), encoding="utf-8")


def run_t18_shadow_oauth_and_error_dedup(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    certs: TestCerts,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T18: Blood --shadow performs 0 OAuth refresh POSTs on 401, bounds error logs, and allows LAN HTTP."""
    test_name = "T18_shadow_oauth_and_error_dedup"
    rust_note = "skip (Rust wrathd has no --shadow mode)"
    errors: list[str] = []
    data: dict[str, Any] = {}
    shadow_daemon: DaemonProcess | None = None
    atv_daemon: DaemonProcess | None = None
    oauth_api: MockHttpServer | None = None
    oauth_token: MockPlainHttpServer | None = None
    atv_srv: MockPlainHttpServer | None = None

    try:
        # Part A: expired/401 mock OAuth integration in --shadow triggers 0 token-refresh POSTs.
        oauth_api = MockHttpServer(
            certs.hue_leaf_cert,
            certs.hue_leaf_key,
            handler=lambda _m, _p, _h, _b: (401, {"errors": [{"description": "expired oauth token"}], "data": []}),
        ).start()
        oauth_token = MockPlainHttpServer(
            handler=lambda _m, _p, _h, _b: (200, {"access_token": "should-never-refresh", "expires_in": 3600}),
        ).start()

        t18_root = tmp_root / "t18_shadow_oauth"
        seed_dir = t18_root / "seed_oauth"
        seed_data = seed_dir / "data"
        seed_cfg = seed_dir / "wrath.toml"
        _build_minimal_vault_config(seed_cfg, seed_data)
        seed_env = base_env(seed_dir)

        rc, out, err = run_cmd(
            [
                str(rust_wrathd),
                "--config",
                str(seed_cfg),
                "vault",
                "seal-oauth",
                "--adapter",
                "/adapters/hue",
                "--name",
                "hue_oauth",
                "--token-url",
                f"http://127.0.0.1:{oauth_token.port}/token",
                "--allowed-host",
                "127.0.0.1",
                "--refresh-token-env",
                "TEST_NEST_REFRESH_TOKEN",
            ],
            env=seed_env,
            cwd=seed_dir,
        )
        if rc != 0:
            errors.append(f"seal-oauth for /adapters/hue failed (rc={rc}): {_short(err or out, 160)}")
        else:
            b_dir = t18_root / "blood_shadow"
            b_data = b_dir / "data"
            b_cfg = b_dir / "wrath.toml"
            b_port = pick_free_port()
            write_wrath_config(
                cfg_path=b_cfg,
                data_dir=b_data,
                http_port=b_port,
                hk_port=pick_free_port(),
                sun=sun,
                include_bridges=True,
                hue_base_url=oauth_api.base_url,
                certs=certs,
                include_homekit=False,
                include_lutron=False,
            )
            vault_dst = b_data / "vault.bin"
            copy_if_exists(seed_data / "vault.bin", vault_dst, mode=0o600)
            copy_if_exists(seed_state_db, b_data / "state.db", mode=0o600)
            vault_before = _sha256_file(vault_dst)

            b_env = base_env(b_dir)
            shadow_daemon = DaemonProcess(
                "blood_t18_shadow",
                blood_wrathd,
                b_cfg,
                b_port,
                b_dir / "wrathd.log",
                b_env,
                extra_args=["--shadow"],
            )
            try:
                shadow_daemon.start()
                ok, msg = shadow_daemon.wait_ready(timeout=startup_timeout)
                if not ok:
                    errors.append(f"blood shadow start failed: {_short(msg, 200)}")
                else:
                    hit_401 = _wait_until(lambda: len(oauth_api.get_requests()) >= 1, timeout=6.0)
                    time.sleep(2.0)
                    api_reqs = oauth_api.get_requests()
                    tok_reqs = oauth_token.get_requests()
                    tok_posts = [r for r in tok_reqs if str(r[0]).upper() == "POST"]
                    data["oauth_api_requests"] = len(api_reqs)
                    data["oauth_token_requests"] = len(tok_reqs)
                    data["oauth_token_posts"] = len(tok_posts)
                    if not hit_401 or len(api_reqs) == 0:
                        errors.append("mock 401 OAuth API received 0 requests in shadow mode")
                    if tok_posts or tok_reqs:
                        errors.append(f"shadow mode issued {len(tok_reqs)} outbound token-refresh request(s) ({len(tok_posts)} POST)")

                    st_el, _h, raw_el, js_el = http_request(
                        "GET", f"{shadow_daemon.base_url}/v1/admin/error-logs", token=ROOT_TOKEN
                    )
                    data["error_logs_status"] = st_el
                    if st_el != 200 or not isinstance(js_el, dict):
                        el_txt = raw_el.decode("utf-8", "replace")
                        errors.append(f"GET /v1/admin/error-logs status={st_el} ({_short(el_txt, 120)})")
                    else:
                        total_entries = int(js_el.get("total_entries") or 0)
                        data["error_log_entries"] = total_entries
                        if total_entries > 100:
                            errors.append(f"error log exploded in shadow mode: total_entries={total_entries} (>100)")
                    log_lines = len(shadow_daemon.read_log().splitlines())
                    data["stdout_log_lines"] = log_lines
                    if log_lines > 500:
                        errors.append(f"daemon stdout log exploded: {log_lines} lines (>500)")
            finally:
                shadow_daemon.stop()
                shadow_daemon = None

            if not vault_dst.exists() or _sha256_file(vault_dst) != vault_before:
                errors.append("shadow mode modified or removed vault.bin during 401 OAuth run")

        # Part B: Apple TV LAN HTTP 127.0.0.1 with matching scheme="http" policy is allowed.
        atv_srv = MockPlainHttpServer(handler=lambda _m, _p, _h, _b: (200, b"")).start()
        atv_seed_dir = t18_root / "seed_atv"
        atv_seed_data = atv_seed_dir / "data"
        atv_seed_cfg = atv_seed_dir / "wrath.toml"
        _build_minimal_vault_config(atv_seed_cfg, atv_seed_data)
        atv_seed_env = base_env(atv_seed_dir)
        atv_seed_env["TEST_ATV_CRED"] = "parity-atv-cred-0123456789abcdef"

        rc_a, out_a, err_a = run_cmd(
            [
                str(rust_wrathd),
                "--config",
                str(atv_seed_cfg),
                "vault",
                "seal-secret",
                "--adapter",
                "/adapters/appletv",
                "--name",
                "appletv_credentials",
                "--kind",
                "bearer-token",
                "--allowed-host",
                "127.0.0.1",
                "--value-env",
                "TEST_ATV_CRED",
            ],
            env=atv_seed_env,
            cwd=atv_seed_dir,
        )
        if rc_a != 0:
            errors.append(f"seal-secret for appletv failed (rc={rc_a}): {_short(err_a or out_a, 160)}")
        else:
            atv_dir = t18_root / "blood_appletv"
            atv_data = atv_dir / "data"
            atv_cfg = atv_dir / "wrath.toml"
            atv_port = pick_free_port()
            atv_toml = "\n".join(
                [
                    "[appletv]",
                    "enabled = true",
                    'owned_prefix = "/appletv"',
                    'allowed_cidrs = ["127.0.0.1/32"]',
                    "",
                    "[[appletv.devices]]",
                    'id = "living"',
                    'host = "127.0.0.1"',
                    f"airplay_port = {atv_srv.port}",
                    'secret_handle = "secret://appletv_credentials"',
                ]
            )
            write_wrath_config(
                cfg_path=atv_cfg,
                data_dir=atv_data,
                http_port=atv_port,
                hk_port=pick_free_port(),
                sun=sun,
                include_bridges=False,
                include_homekit=False,
                extra_toml=atv_toml,
            )
            copy_if_exists(atv_seed_data / "vault.bin", atv_data / "vault.bin", mode=0o600)
            atv_env = base_env(atv_dir)
            atv_daemon = DaemonProcess("blood_t18_atv", blood_wrathd, atv_cfg, atv_port, atv_dir / "wrathd.log", atv_env)
            try:
                atv_daemon.start()
                ok_a, msg_a = atv_daemon.wait_ready(timeout=startup_timeout)
                if not ok_a:
                    errors.append(f"blood appletv start failed: {_short(msg_a, 200)}")
                else:
                    atv_path: str | None = None
                    deadline = time.monotonic() + 6.0
                    while time.monotonic() < deadline:
                        st_d, devs, _ = fetch_devices(atv_daemon.base_url)
                        if st_d == 200:
                            for d in devs:
                                dp = str(d.get("path") or "")
                                if dp.startswith("/appletv/devices/"):
                                    atv_path = dp
                                    break
                            if atv_path is not None:
                                break
                        time.sleep(0.2)
                    data["appletv_path"] = atv_path
                    if atv_path is None:
                        errors.append("Apple TV device did not mount under /appletv/devices/")
                    else:
                        atv_srv.clear_requests()
                        st_pb, js_pb, raw_pb = _submit_request(
                            atv_daemon.base_url, atv_path, "playback@1", {"state": "paused"}
                        )
                        data["appletv_req_status"] = st_pb
                        if st_pb != 200:
                            pb_txt = raw_pb.decode("utf-8", "replace")
                            errors.append(f"Apple TV playback@1 request status={st_pb} ({_short(pb_txt, 140)})")
                        got_http = _wait_until(
                            lambda: any(str(m).upper() == "POST" and p.startswith("/rate") for m, p, _h, _b in atv_srv.get_requests()),
                            timeout=4.0,
                        )
                        atv_reqs = atv_srv.get_requests()
                        data["appletv_http_requests"] = len(atv_reqs)
                        data["appletv_rate_post"] = got_http
                        if not got_http:
                            errors.append(f"Apple TV LAN HTTP mock did not receive POST /rate (seen={len(atv_reqs)})")
            finally:
                atv_daemon.stop()
                atv_daemon = None

        blood_ok = not errors
        detail = (
            f"401_hits={data.get('oauth_api_requests', 0)}, refresh_posts=0, "
            f"err_logs={data.get('error_log_entries', 0)}, atv_http={data.get('appletv_rate_post')}"
            if blood_ok
            else "; ".join(errors[:2])
        )
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail=detail,
            diff_detail="ok (blood-only)" if blood_ok else "; ".join(errors[:2]),
            blood_errors=errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        if shadow_daemon is not None:
            shadow_daemon.stop()
        if atv_daemon is not None:
            atv_daemon.stop()
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )
    finally:
        if atv_srv is not None:
            atv_srv.stop()
        if oauth_token is not None:
            oauth_token.stop()
        if oauth_api is not None:
            oauth_api.stop()


def run_t19_adaptive_lighting_actuation_and_count(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    certs: TestCerts,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T19: [adaptive_lighting] master zone tracks active_lights (1 ON, 0 OFF without '0/1 active') and emits color_temp PUT."""
    test_name = "T19_adaptive_lighting_actuation_and_count"
    zone_path = "/adaptive_lighting/master"
    al_toml = "\n".join(
        [
            "[adaptive_lighting]",
            "enabled = true",
            'owned_prefix = "/adaptive_lighting"',
            "",
            "[adaptive_lighting.curve]",
            "min_kelvin = 2200",
            "max_kelvin = 5500",
            "",
            "[[adaptive_lighting.zones]]",
            'name = "master"',
            "enabled = true",
            "",
            "[[adaptive_lighting.zones.lights]]",
            f'path = "{HUE_PATH_LAMP}"',
            'brightness = "no"',
            'color_temp = "yes"',
        ]
    )

    def run_side(label: str, binary: Path) -> SideResult:
        errors: list[str] = []
        data: dict[str, Any] = {}
        hue.reset(drop_sse=True)
        time.sleep(0.1)

        s_dir = tmp_root / "t19_adaptive_lighting" / label
        data_dir = s_dir / "data"
        cfg_path = s_dir / "wrath.toml"
        http_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=pick_free_port(),
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
            include_homekit=False,
            include_lutron=False,
            extra_toml=al_toml,
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)

        env = base_env(s_dir)
        daemon = DaemonProcess(f"{label}_t19", binary, cfg_path, http_port, s_dir / "wrathd.log", env)
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                return SideResult(ok=False, detail=f"start failed: {_short(msg, 120)}", errors=[msg])
            base = daemon.base_url
            _wait_for_paths(base, {HUE_PATH_LAMP, zone_path}, timeout=10.0)
            _, devs, _ = fetch_devices(base)
            zone_init = find_device(devs, zone_path)
            if zone_init is None:
                return SideResult(ok=False, detail=f"missing zone device {zone_path}", errors=[f"missing {zone_path}"])

            zone_on = poll_device(base, zone_path, lambda d: _zone_active_lights(d) == 1, timeout=6.0)
            on_count = _zone_active_lights(zone_on)
            on_summary = str((zone_on or {}).get("summary") or "")
            boot_ct_put = _has_hue_color_temp_put(hue.get_writes())
            data["active_on"] = on_count
            data["summary_on"] = on_summary
            data["boot_color_temp_put"] = boot_ct_put
            if on_count != 1:
                errors.append(f"expected active_lights=1 while lamp ON, got {on_count!r} ({_short(zone_on, 140)})")
            if "1/1 active" not in on_summary:
                errors.append(f"expected '1/1 active' in ON summary, got {on_summary!r}")

            # Turn lamp OFF -> active_lights == 0 and summary drops '0/1 active'
            st_off, _joff, raw_off = _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": False})
            if st_off != 200:
                off_txt = raw_off.decode("utf-8", "replace")
                errors.append(f"lamp OFF request status={st_off} ({_short(off_txt, 100)})")
            poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is False, timeout=4.0)
            zone_off = poll_device(base, zone_path, lambda d: _zone_active_lights(d) == 0, timeout=5.0)
            off_count = _zone_active_lights(zone_off)
            off_summary = str((zone_off or {}).get("summary") or "")
            data["active_off"] = off_count
            data["summary_off"] = off_summary
            if off_count != 0:
                errors.append(f"expected active_lights=0 while lamp OFF, got {off_count!r} ({_short(zone_off, 140)})")
            if "0/1 active" in off_summary:
                errors.append(f"OFF summary must drop '0/1 active', got {off_summary!r}")

            # Turn lamp ON -> active_lights returns to 1 and emits color_temp@1 PUT to mock Hue
            hue.clear_writes()
            st_on, _jon, raw_on = _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": True})
            if st_on != 200:
                on_txt = raw_on.decode("utf-8", "replace")
                errors.append(f"lamp ON request status={st_on} ({_short(on_txt, 100)})")
            poll_device(base, HUE_PATH_LAMP, lambda d: device_is_on(d) is True, timeout=4.0)
            zone_on2 = poll_device(base, zone_path, lambda d: _zone_active_lights(d) == 1, timeout=5.0)
            on2_count = _zone_active_lights(zone_on2)
            data["active_on_again"] = on2_count
            if on2_count != 1:
                errors.append(f"expected active_lights=1 after turning lamp back ON, got {on2_count!r}")

            post_on_ct_put = _wait_until(lambda: _has_hue_color_temp_put(hue.get_writes()), timeout=5.0)
            has_ct_put = boot_ct_put or post_on_ct_put
            zone_state = (zone_on2 or {}).get("state") if isinstance(zone_on2, dict) else None
            has_target_kelvin = isinstance(zone_state, dict) and zone_state.get("target_kelvin") is not None
            data["post_on_color_temp_put"] = post_on_ct_put
            data["color_temp_put"] = has_ct_put
            data["has_target_kelvin"] = has_target_kelvin
            if label == "blood":
                if not has_ct_put:
                    errors.append("adaptive lighting did not emit a color_temp@1 PUT to mock Hue")
            elif has_target_kelvin and not has_ct_put:
                errors.append("adaptive lighting had target_kelvin but emitted no color_temp@1 PUT")
        finally:
            daemon.stop()

        return SideResult(
            ok=not errors,
            detail=f"active={data.get('active_on')}->{data.get('active_off')}->{data.get('active_on_again')} ct_put={data.get('color_temp_put')}" if not errors else "; ".join(errors[:2]),
            data=data,
            errors=errors,
        )

    r_res = run_side("rust", rust_wrathd)
    b_res = run_side("blood", blood_wrathd)
    diffs: list[str] = []
    for fld in ("active_on", "active_off", "active_on_again"):
        if r_res.data.get(fld) != b_res.data.get(fld):
            diffs.append(f"{fld}: rust={r_res.data.get(fld)} blood={b_res.data.get(fld)}")
    if r_res.data.get("color_temp_put") and not b_res.data.get("color_temp_put"):
        diffs.append("color_temp_put: rust=True blood=False")
    diff_ok = not diffs
    return TestOutcome(
        test=test_name,
        rust_ok=r_res.ok,
        blood_ok=b_res.ok,
        diff_ok=diff_ok,
        rust_detail=r_res.detail,
        blood_detail=b_res.detail,
        diff_detail="match" if diff_ok else "; ".join(diffs[:3]),
        rust_errors=r_res.errors,
        blood_errors=b_res.errors,
        rust_data=r_res.data,
        blood_data=b_res.data,
    )


def run_t21_approvals_lifecycle(
    tmp_root: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    certs: TestCerts,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T21: POST /v1/approvals -> GET /v1/approvals fields -> POST /v1/approvals/{id} replay/expiry checks."""
    test_name = "T21_approvals_lifecycle"
    rust_note = "skip (Rust POST /v1/approvals requires protected load + household agent)"
    errors: list[str] = []
    data: dict[str, Any] = {}
    daemon: DaemonProcess | None = None

    try:
        hue.reset(drop_sse=True)
        time.sleep(0.1)

        b_dir = tmp_root / "t21_approvals" / "blood"
        data_dir = b_dir / "data"
        cfg_path = b_dir / "wrath.toml"
        http_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=pick_free_port(),
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
            include_homekit=False,
            include_lutron=False,
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)

        env = base_env(b_dir)
        daemon = DaemonProcess("blood_t21", blood_wrathd, cfg_path, http_port, b_dir / "wrathd.log", env)
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"blood_t21 start failed: {_short(msg, 200)}")
            else:
                base = daemon.base_url
                _wait_for_paths(base, {HUE_PATH_LAMP}, timeout=10.0)
                _, devs, _ = fetch_devices(base)
                lamp_id = _device_id(find_device(devs, HUE_PATH_LAMP))
                if not lamp_id:
                    errors.append("missing Hue lamp device id")
                else:
                    # 1. Queue an approval via POST /v1/approvals -> 202 ApprovalTicket
                    st_cr, _h, raw_cr, js_cr = http_request(
                        "POST",
                        f"{base}/v1/approvals",
                        token=ROOT_TOKEN,
                        body={
                            "device_id": lamp_id,
                            "request": {
                                "path": HUE_PATH_LAMP,
                                "schema": "switch@1",
                                "payload": {"on": False},
                                "deadline_ms": 5000,
                            },
                            "reason": "parity approval lifecycle check",
                        },
                    )
                    data["create_status"] = st_cr
                    approval_id = js_cr.get("approval_id") if isinstance(js_cr, dict) else None
                    if st_cr != 202 or not isinstance(approval_id, str) or not UUID_RE.match(approval_id):
                        cr_txt = raw_cr.decode("utf-8", "replace")
                        errors.append(f"POST /v1/approvals status={st_cr} body={_short(cr_txt, 140)}")
                    else:
                        data["approval_id"] = approval_id
                        # 2. GET /v1/approvals returns payload + change + correlation_id + payload_hash + expires_at
                        st_ls, _h, raw_ls, js_ls = http_request("GET", f"{base}/v1/approvals", token=ROOT_TOKEN)
                        data["list_status"] = st_ls
                        items = js_ls.get("approvals") if isinstance(js_ls, dict) else None
                        entry = next((it for it in (items or []) if isinstance(it, dict) and it.get("id") == approval_id), None)
                        if st_ls != 200 or entry is None:
                            ls_txt = raw_ls.decode("utf-8", "replace")
                            errors.append(f"GET /v1/approvals missing {approval_id} (status={st_ls}, body={_short(ls_txt, 140)})")
                        else:
                            payload = entry.get("payload")
                            change = entry.get("change")
                            cid = entry.get("correlation_id")
                            phash = entry.get("payload_hash")
                            exp_at = entry.get("expires_at")
                            data["has_payload"] = payload == {"on": False}
                            data["has_change"] = isinstance(change, str) and len(change) > 0
                            data["has_correlation_id"] = isinstance(cid, str) and bool(UUID_RE.match(cid))
                            data["has_payload_hash"] = isinstance(phash, str) and len(phash) == 64
                            data["has_expires_at"] = isinstance(exp_at, str) and len(exp_at) > 0
                            if payload != {"on": False}:
                                errors.append(f"approval payload={payload!r}, expected {{'on': False}}")
                            if not isinstance(change, str) or not change:
                                errors.append(f"approval missing non-empty change string: {change!r}")
                            if not isinstance(cid, str) or not UUID_RE.match(cid):
                                errors.append(f"approval missing UUID correlation_id: {cid!r}")
                            if not isinstance(phash, str) or len(phash) != 64:
                                errors.append(f"approval missing 64-hex payload_hash: {phash!r}")
                            if not isinstance(exp_at, str) or not exp_at:
                                errors.append(f"approval missing expires_at: {exp_at!r}")

                            if isinstance(cid, str) and isinstance(phash, str) and isinstance(exp_at, str):
                                # 3a. Missing correlation_id -> 400
                                st_mc, _h, raw_mc, _jmc = http_request(
                                    "POST",
                                    f"{base}/v1/approvals/{approval_id}",
                                    token=ROOT_TOKEN,
                                    body={"approved": True, "payload_hash": phash, "expires_at": exp_at},
                                )
                                data["missing_corr_status"] = st_mc
                                if st_mc != 400:
                                    mc_txt = raw_mc.decode("utf-8", "replace")
                                    errors.append(f"missing correlation_id status={st_mc}, expected 400 ({_short(mc_txt, 100)})")

                                # 3b. Mismatched payload_hash -> 409 payload_hash_mismatch
                                bad_hash = "f" * 64 if phash != "f" * 64 else "0" * 64
                                st_bh, _h, raw_bh, js_bh = http_request(
                                    "POST",
                                    f"{base}/v1/approvals/{approval_id}",
                                    token=ROOT_TOKEN,
                                    body={"approved": True, "correlation_id": cid, "payload_hash": bad_hash, "expires_at": exp_at},
                                )
                                data["bad_hash_status"] = st_bh
                                if st_bh != 409:
                                    bh_txt = raw_bh.decode("utf-8", "replace")
                                    errors.append(f"mismatched payload_hash status={st_bh}, expected 409 ({_short(bh_txt, 100)})")
                                elif _error_code(js_bh) != "payload_hash_mismatch":
                                    errors.append(f"mismatched payload_hash code={_error_code(js_bh)!r}")

                                # 3c. Expired/mismatched expires_at -> 409
                                st_ex, _h, raw_ex, _jex = http_request(
                                    "POST",
                                    f"{base}/v1/approvals/{approval_id}",
                                    token=ROOT_TOKEN,
                                    body={"approved": True, "correlation_id": cid, "payload_hash": phash, "expires_at": "1970-01-01T00:00:01Z"},
                                )
                                data["expired_ts_status"] = st_ex
                                if st_ex not in (400, 409):
                                    ex_txt = raw_ex.decode("utf-8", "replace")
                                    errors.append(f"expired expires_at status={st_ex}, expected 400/409 ({_short(ex_txt, 100)})")

                                # 3d. Unknown/expired ticket UUID -> 404
                                st_uk, _h, raw_uk, _juk = http_request(
                                    "POST",
                                    f"{base}/v1/approvals/{UNKNOWN_UUID}",
                                    token=ROOT_TOKEN,
                                    body={"approved": False, "correlation_id": cid, "payload_hash": phash, "expires_at": exp_at},
                                )
                                data["unknown_ticket_status"] = st_uk
                                if st_uk not in (404, 409):
                                    uk_txt = raw_uk.decode("utf-8", "replace")
                                    errors.append(f"unknown approval ticket status={st_uk}, expected 404/409 ({_short(uk_txt, 100)})")

                                # 3e. Self-approval with valid replay bindings is rejected (403 forbidden)
                                st_self, _h, raw_self, _jself = http_request(
                                    "POST",
                                    f"{base}/v1/approvals/{approval_id}",
                                    token=ROOT_TOKEN,
                                    body={"approved": True, "correlation_id": cid, "payload_hash": phash, "expires_at": exp_at},
                                )
                                data["self_approve_status"] = st_self
                                if st_self != 403:
                                    self_txt = raw_self.decode("utf-8", "replace")
                                    errors.append(f"self-approval status={st_self}, expected 403 ({_short(self_txt, 100)})")
        finally:
            daemon.stop()

        blood_ok = not errors
        detail = (
            f"create=202 missing_cid={data.get('missing_corr_status')} "
            f"bad_hash={data.get('bad_hash_status')} expired={data.get('expired_ts_status')} "
            f"self={data.get('self_approve_status')}"
            if blood_ok
            else "; ".join(errors[:2])
        )
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail=detail,
            diff_detail="ok (blood-only)" if blood_ok else "; ".join(errors[:2]),
            blood_errors=errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        if daemon is not None:
            daemon.stop()
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )


def run_t22_integration_admin_and_pairing_routes(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T22: Integration admin, pairing, HomeKit pairing routes, disabled-HomeKit 404, and non-empty catalog."""
    test_name = "T22_integration_admin_and_pairing_routes"

    def run_side(label: str, binary: Path) -> SideResult:
        errors: list[str] = []
        data: dict[str, Any] = {}
        s_dir = tmp_root / "t22_integrations" / label
        data_dir = s_dir / "data"
        cfg_path = s_dir / "wrath.toml"
        http_port = pick_free_port()
        hk_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=hk_port,
            sun=sun,
            include_bridges=False,
            include_homekit=False,
        )
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)

        env = base_env(s_dir)
        daemon = DaemonProcess(f"{label}_t22", binary, cfg_path, http_port, s_dir / "wrathd.log", env)
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                return SideResult(ok=False, detail=f"start failed: {_short(msg, 120)}", errors=[msg])
            base = daemon.base_url

            # 1. GET /v1/integrations/homekit/pairing -> 404 when HomeKit is disabled/unconfigured
            st_hk_get, _h, raw_hk, js_hk = http_request(
                "GET", f"{base}/v1/integrations/homekit/pairing", token=ROOT_TOKEN
            )
            data["homekit_get_status"] = st_hk_get
            if st_hk_get != 404:
                hk_txt = raw_hk.decode("utf-8", "replace")
                errors.append(f"GET /v1/integrations/homekit/pairing (disabled) status={st_hk_get}, expected 404 ({_short(hk_txt, 120)})")
            elif label == "blood":
                nested = js_hk.get("error") if isinstance(js_hk, dict) else None
                if not isinstance(nested, dict) or nested.get("code") != "unknown_integration":
                    errors.append(f"disabled homekit pairing missing nested error.code=unknown_integration ({_short(js_hk, 120)})")

            # 2. GET /v1/integrations/catalog -> non-empty catalog
            st_cat, _h, raw_cat, js_cat = http_request(
                "GET", f"{base}/v1/integrations/catalog", token=ROOT_TOKEN
            )
            data["catalog_status"] = st_cat
            cat_items = js_cat.get("integrations") if isinstance(js_cat, dict) else None
            data["catalog_count"] = len(cat_items) if isinstance(cat_items, list) else 0
            if st_cat != 200 or not isinstance(cat_items, list) or len(cat_items) == 0:
                cat_txt = raw_cat.decode("utf-8", "replace")
                errors.append(f"GET /v1/integrations/catalog status={st_cat} count={data['catalog_count']} ({_short(cat_txt, 120)})")

            # 3. GET /v1/integrations/pairing/nonexistent -> 404 (NOT 405!)
            st_pn, _h, raw_pn, _jpn = http_request(
                "GET", f"{base}/v1/integrations/pairing/nonexistent", token=ROOT_TOKEN
            )
            data["pairing_nonexistent_status"] = st_pn
            if st_pn != 404:
                pn_txt = raw_pn.decode("utf-8", "replace")
                errors.append(f"GET /v1/integrations/pairing/nonexistent status={st_pn}, expected 404 ({_short(pn_txt, 120)})")

            # 4. POST/PATCH/DELETE /v1/integrations/{id} are routed (config-managed 'sun' -> 409 on Blood)
            for method, body in (
                ("POST", {"values": {}}),
                ("PATCH", {"enabled": True}),
                ("DELETE", None),
            ):
                st_m, _h, raw_m, js_m = http_request(
                    method, f"{base}/v1/integrations/sun", token=ROOT_TOKEN, body=body
                )
                key = f"{method.lower()}_sun_status"
                data[key] = st_m
                if st_m == 405:
                    errors.append(f"{method} /v1/integrations/sun returned 405 (unrouted)")
                elif label == "blood":
                    if st_m != 409:
                        m_txt = raw_m.decode("utf-8", "replace")
                        errors.append(f"blood {method} /v1/integrations/sun status={st_m}, expected 409 ({_short(m_txt, 100)})")
                    elif _error_code(js_m) != "managed_by_config_file":
                        errors.append(f"blood {method} /v1/integrations/sun code={_error_code(js_m)!r}")
                elif st_m not in (200, 201, 404, 409, 422):
                    m_txt = raw_m.decode("utf-8", "replace")
                    errors.append(f"{method} /v1/integrations/sun unexpected status={st_m} ({_short(m_txt, 100)})")

            # 5. POST /v1/integrations/{id}/pairing is routed
            st_hp, _h, raw_hp, js_hp = http_request(
                "POST", f"{base}/v1/integrations/hue/pairing", token=ROOT_TOKEN, body={"values": {}}
            )
            data["hue_start_pairing_status"] = st_hp
            if st_hp in (404, 405):
                hp_txt = raw_hp.decode("utf-8", "replace")
                errors.append(f"POST /v1/integrations/hue/pairing returned {st_hp} ({_short(hp_txt, 100)})")
            elif label == "blood":
                pid = js_hp.get("pairing_id") if isinstance(js_hp, dict) else None
                if st_hp != 201 or not isinstance(pid, str) or not pid:
                    hp_txt = raw_hp.decode("utf-8", "replace")
                    errors.append(f"blood POST /v1/integrations/hue/pairing status={st_hp} ({_short(hp_txt, 120)})")
                else:
                    st_pg, _h, _r, _j = http_request("GET", f"{base}/v1/integrations/pairing/{pid}", token=ROOT_TOKEN)
                    st_pd, _h, _r, _j = http_request("DELETE", f"{base}/v1/integrations/pairing/{pid}", token=ROOT_TOKEN)
                    if st_pg != 200 or st_pd != 200:
                        errors.append(f"hue pairing lifecycle GET={st_pg} DELETE={st_pd}, expected 200/200")
            elif st_hp == 201 and isinstance(js_hp, dict) and isinstance(js_hp.get("pairing_id"), str):
                http_request("DELETE", f"{base}/v1/integrations/pairing/{js_hp['pairing_id']}", token=ROOT_TOKEN)

            # 6. POST /v1/integrations/homekit/pairing is routed
            st_hkp, _h, raw_hkp, js_hkp = http_request(
                "POST",
                f"{base}/v1/integrations/homekit/pairing",
                token=ROOT_TOKEN,
                body={"values": {"listen_address": "127.0.0.1", "port": hk_port}},
            )
            data["homekit_start_pairing_status"] = st_hkp
            if st_hkp in (404, 405):
                hkp_txt = raw_hkp.decode("utf-8", "replace")
                errors.append(f"POST /v1/integrations/homekit/pairing returned {st_hkp} ({_short(hkp_txt, 100)})")
            elif label == "blood":
                hk_pid = js_hkp.get("pairing_id") if isinstance(js_hkp, dict) else None
                if st_hkp != 201 or not isinstance(hk_pid, str) or not hk_pid:
                    hkp_txt = raw_hkp.decode("utf-8", "replace")
                    errors.append(f"blood POST /v1/integrations/homekit/pairing status={st_hkp} ({_short(hkp_txt, 120)})")
                else:
                    http_request("DELETE", f"{base}/v1/integrations/pairing/{hk_pid}", token=ROOT_TOKEN)
            elif st_hkp == 201 and isinstance(js_hkp, dict) and isinstance(js_hkp.get("pairing_id"), str):
                http_request("DELETE", f"{base}/v1/integrations/pairing/{js_hkp['pairing_id']}", token=ROOT_TOKEN)
        finally:
            daemon.stop()

        return SideResult(
            ok=not errors,
            detail=f"catalog={data.get('catalog_count')} hk_get=404 pair_404=404" if not errors else "; ".join(errors[:2]),
            data=data,
            errors=errors,
        )

    r_res = run_side("rust", rust_wrathd)
    b_res = run_side("blood", blood_wrathd)
    diffs: list[str] = []
    for fld in ("homekit_get_status", "catalog_status", "pairing_nonexistent_status"):
        if r_res.data.get(fld) != b_res.data.get(fld):
            diffs.append(f"{fld}: rust={r_res.data.get(fld)} blood={b_res.data.get(fld)}")
    diff_ok = not diffs
    return TestOutcome(
        test=test_name,
        rust_ok=r_res.ok,
        blood_ok=b_res.ok,
        diff_ok=diff_ok,
        rust_detail=r_res.detail,
        blood_detail=b_res.detail,
        diff_detail="match" if diff_ok else "; ".join(diffs[:3]),
        rust_errors=r_res.errors,
        blood_errors=b_res.errors,
        rust_data=r_res.data,
        blood_data=b_res.data,
    )


def run_t24_sse_filtering_and_status(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    certs: TestCerts,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T24: Concurrent SSE schema filtering, invalid include_retained=maybe -> 400, failing integration -> 'failed'."""
    test_name = "T24_sse_filtering_and_status"

    def run_side(label: str, binary: Path) -> SideResult:
        errors: list[str] = []
        data: dict[str, Any] = {}
        hue.reset(drop_sse=True)
        time.sleep(0.1)

        s_dir = tmp_root / "t24_sse_status" / label
        data_dir = s_dir / "data"
        cfg_path = s_dir / "wrath.toml"
        http_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=pick_free_port(),
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
            insteon_serial_port="/nonexistent/wrath-parity-missing-tty",
            include_homekit=False,
            include_lutron=False,
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)

        env = base_env(s_dir)
        daemon = DaemonProcess(f"{label}_t24", binary, cfg_path, http_port, s_dir / "wrathd.log", env)
        c_sw: SseClient | None = None
        c_br: SseClient | None = None
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                return SideResult(ok=False, detail=f"start failed: {_short(msg, 120)}", errors=[msg])
            base = daemon.base_url
            _wait_for_paths(base, {HUE_PATH_LAMP}, timeout=10.0)

            # 1. Invalid include_retained=maybe -> 400
            st_bad, _h, raw_bad, _jbad = http_request(
                "GET", f"{base}/v1/events?include_retained=maybe", token=ROOT_TOKEN
            )
            data["invalid_include_retained_status"] = st_bad
            if st_bad != 400:
                bad_txt = raw_bad.decode("utf-8", "replace")
                errors.append(f"include_retained=maybe status={st_bad}, expected 400 ({_short(bad_txt, 100)})")

            # 2. Two concurrent SSE clients filtering distinct schemas
            c_sw = SseClient(
                "127.0.0.1",
                http_port,
                "/v1/events?include_retained=false&path_glob=%2Fhue%2F**&schema=switch%401",
                ROOT_TOKEN,
            )
            c_br = SseClient(
                "127.0.0.1",
                http_port,
                "/v1/events?include_retained=false&path_glob=%2Fhue%2F**&schema=brightness%401",
                ROOT_TOKEN,
            )
            st_sw = c_sw.connect()
            st_br = c_br.connect()
            if st_sw != 200 or st_br != 200:
                errors.append(f"SSE connect failed sw={st_sw} br={st_br}")
            else:
                c_sw.wait_for(_sse_has_connected, timeout=4.0)
                c_br.wait_for(_sse_has_connected, timeout=4.0)
                sw_before = len(c_sw.frames)
                br_before = len(c_br.frames)

                _submit_request(base, HUE_PATH_LAMP, "switch@1", {"on": False})
                _submit_request(base, HUE_PATH_LAMP, "brightness@1", {"level": 0.4})

                c_sw.wait_for(lambda fs: any(f.event == "wrath" for f in fs[sw_before:]), timeout=5.0)
                c_br.wait_for(lambda fs: any(f.event == "wrath" for f in fs[br_before:]), timeout=5.0)
                time.sleep(0.35)
                c_sw.close()
                c_br.close()
                sw_frames = list(c_sw.frames[sw_before:])
                br_frames = list(c_br.frames[br_before:])
                c_sw = None
                c_br = None

                sw_events = [_sse_extract_event(f) for f in sw_frames if f.event == "wrath"]
                br_events = [_sse_extract_event(f) for f in br_frames if f.event == "wrath"]
                sw_schemas = sorted({sc for _p, sc in sw_events if sc})
                br_schemas = sorted({sc for _p, sc in br_events if sc})
                data["sw_count"] = len(sw_events)
                data["br_count"] = len(br_events)
                data["sw_schemas"] = sw_schemas
                data["br_schemas"] = br_schemas
                if not sw_events:
                    errors.append("switch@1 SSE client received 0 wrath events")
                elif any(sc != "switch@1" for _p, sc in sw_events):
                    errors.append(f"switch@1 SSE client leaked schemas: {sw_schemas}")
                if any(p is not None and not p.startswith("/hue/") for p, _sc in sw_events):
                    errors.append(f"switch@1 SSE client leaked non-/hue/ path: {sw_events[:3]}")
                if not br_events:
                    errors.append("brightness@1 SSE client received 0 wrath events")
                elif any(sc != "brightness@1" for _p, sc in br_events):
                    errors.append(f"brightness@1 SSE client leaked schemas: {br_schemas}")
                if any(p is not None and not p.startswith("/hue/") for p, _sc in br_events):
                    errors.append(f"brightness@1 SSE client leaked non-/hue/ path: {br_events[:3]}")

            # 3. Failing integration reports 'failed' (never 'error')
            inst_state: str | None = None
            all_states: dict[str, str] = {}
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                st_i, _h, _r, js_i = http_request("GET", f"{base}/v1/integrations", token=ROOT_TOKEN)
                if st_i == 200 and isinstance(js_i, dict) and isinstance(js_i.get("integrations"), list):
                    all_states = {
                        str(it.get("id")): str(it.get("state"))
                        for it in js_i["integrations"]
                        if isinstance(it, dict) and it.get("id")
                    }
                    inst_state = all_states.get("insteon")
                    if inst_state is not None and inst_state != "starting":
                        break
                time.sleep(0.2)
            data["insteon_state"] = inst_state
            bad_wire = {k: v for k, v in all_states.items() if v not in VALID_INTEGRATION_STATES}
            if bad_wire:
                errors.append(f"invalid integration wire states: {bad_wire}")
            if inst_state is None:
                errors.append("failing insteon integration missing from /v1/integrations")
            elif inst_state == "error":
                errors.append("failing insteon integration reported 'error' instead of 'failed' or 'retrying'")
            elif inst_state not in ("failed", "retrying"):
                errors.append(f"{label} failing insteon state={inst_state!r}, expected 'failed' or 'retrying'")
        finally:
            if c_sw is not None:
                c_sw.close()
            if c_br is not None:
                c_br.close()
            daemon.stop()

        return SideResult(
            ok=not errors,
            detail=f"bad_q=400 sw={data.get('sw_count')} br={data.get('br_count')} insteon={data.get('insteon_state')}" if not errors else "; ".join(errors[:2]),
            data=data,
            errors=errors,
        )

    r_res = run_side("rust", rust_wrathd)
    b_res = run_side("blood", blood_wrathd)
    diffs: list[str] = []
    if r_res.data.get("invalid_include_retained_status") != b_res.data.get("invalid_include_retained_status"):
        diffs.append(
            f"invalid_include_retained: rust={r_res.data.get('invalid_include_retained_status')} "
            f"blood={b_res.data.get('invalid_include_retained_status')}"
        )
    if r_res.data.get("sw_schemas") != b_res.data.get("sw_schemas"):
        diffs.append(f"sw_schemas: rust={r_res.data.get('sw_schemas')} blood={b_res.data.get('sw_schemas')}")
    if r_res.data.get("br_schemas") != b_res.data.get("br_schemas"):
        diffs.append(f"br_schemas: rust={r_res.data.get('br_schemas')} blood={b_res.data.get('br_schemas')}")
    diff_ok = not diffs
    return TestOutcome(
        test=test_name,
        rust_ok=r_res.ok,
        blood_ok=b_res.ok,
        diff_ok=diff_ok,
        rust_detail=r_res.detail,
        blood_detail=b_res.detail,
        diff_detail="match" if diff_ok else "; ".join(diffs[:3]),
        rust_errors=r_res.errors,
        blood_errors=b_res.errors,
        rust_data=r_res.data,
        blood_data=b_res.data,
    )


def _check_wrathbk1_archive(path: Path, label: str, errors: list[str]) -> bool:
    if not path.is_file():
        errors.append(f"{label}: archive not created at {path}")
        return False
    raw = path.read_bytes()
    if len(raw) < 12 or raw[:8] != b"WRATHBK1":
        errors.append(f"{label}: bad WRATHBK1 magic (len={len(raw)}, head={raw[:8]!r})")
        return False
    header_len = int.from_bytes(raw[8:12], "big")
    if header_len == 0 or len(raw) <= 12 + header_len + 16:
        errors.append(f"{label}: truncated WRATHBK1 frame (len={len(raw)}, header_len={header_len})")
        return False
    try:
        header = json.loads(raw[12 : 12 + header_len].decode("utf-8"))
    except Exception as exc:
        errors.append(f"{label}: invalid WRATHBK1 header JSON: {exc}")
        return False
    if not isinstance(header, dict):
        errors.append(f"{label}: WRATHBK1 header is not a JSON object")
        return False
    return True


def run_t26_wrathbk1_backup_roundtrip(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    seed_vault: Path,
    seed_state_db: Path,
) -> TestOutcome:
    """T26: WRATHBK1 backup create/verify/list, passphrase policy (no vault.key fallback), and Rust<->Blood roundtrip."""
    test_name = "T26_wrathbk1_backup_roundtrip"
    rust_errors: list[str] = []
    blood_errors: list[str] = []
    data: dict[str, Any] = {}

    t26_root = tmp_root / "t26_backup"
    neg_dir = t26_root / "neg_src"
    neg_data = neg_dir / "data"
    neg_cfg = neg_dir / "wrath.toml"
    write_wrath_config(neg_cfg, neg_data, pick_free_port(), pick_free_port(), sun, include_bridges=False, include_homekit=False)
    write_rooms_toml(neg_data)
    copy_if_exists(seed_vault, neg_data / "vault.bin", mode=0o600)
    copy_if_exists(seed_state_db, neg_data / "state.db", mode=0o600)
    # Place vault.key to confirm backup NEVER falls back to it when WRATH_BACKUP_PASSPHRASE is absent/short.
    vk = neg_data / "vault.key"
    vk.write_text("vault-key-must-never-be-used-for-backups-0123456789abcdef\n", encoding="utf-8")
    os.chmod(vk, 0o600)

    src_dir = t26_root / "clean_src"
    src_data = src_dir / "data"
    src_cfg = src_dir / "wrath.toml"
    write_wrath_config(src_cfg, src_data, pick_free_port(), pick_free_port(), sun, include_bridges=False, include_homekit=False)
    write_rooms_toml(src_data)
    copy_if_exists(seed_vault, src_data / "vault.bin", mode=0o600)
    copy_if_exists(seed_state_db, src_data / "state.db", mode=0o600)

    archives_dir = t26_root / "archives"
    archives_dir.mkdir(parents=True, exist_ok=True)
    blood_archive = archives_dir / "blood.wrathbak"
    rust_archive = archives_dir / "rust.wrathbak"

    # 1. Missing WRATH_BACKUP_PASSPHRASE must fail (even with vault.key + WRATH_VAULT_PASSPHRASE present).
    env_missing = base_env(neg_dir)
    env_missing.pop("WRATH_BACKUP_PASSPHRASE", None)
    bad_out_1 = archives_dir / "missing-pass.wrathbak"
    rc_m, out_m, err_m = run_cmd(
        [str(blood_wrathd), "backup", "create", "--config", str(neg_cfg), "--output", str(bad_out_1)],
        env=env_missing,
        cwd=neg_dir,
        timeout=20.0,
    )
    data["missing_pass_rc"] = rc_m
    if rc_m == 0 or bad_out_1.exists():
        blood_errors.append(f"backup create succeeded without WRATH_BACKUP_PASSPHRASE (rc={rc_m}): {_short(out_m or err_m, 120)}")

    # 2. Short passphrase (< 12 bytes) must fail.
    env_short = dict(env_missing)
    env_short["WRATH_BACKUP_PASSPHRASE"] = "short-pass1"
    bad_out_2 = archives_dir / "short-pass.wrathbak"
    rc_s, out_s, err_s = run_cmd(
        [str(blood_wrathd), "backup", "create", "--config", str(neg_cfg), "--output", str(bad_out_2)],
        env=env_short,
        cwd=neg_dir,
        timeout=20.0,
    )
    data["short_pass_rc"] = rc_s
    if rc_s == 0 or bad_out_2.exists():
        blood_errors.append(f"backup create accepted 11-char passphrase (rc={rc_s}): {_short(out_s or err_s, 120)}")

    # 3. Blood backup create with valid passphrase.
    env_ok = base_env(src_dir)
    env_ok["WRATH_BACKUP_PASSPHRASE"] = BACKUP_PASSPHRASE
    rc_bc, out_bc, err_bc = run_cmd(
        [str(blood_wrathd), "backup", "create", "--config", str(src_cfg), "--output", str(blood_archive)],
        env=env_ok,
        cwd=src_dir,
        timeout=30.0,
    )
    data["blood_create_rc"] = rc_bc
    blood_archive_ok = False
    if rc_bc != 0:
        blood_errors.append(f"blood backup create failed (rc={rc_bc}): {_short(err_bc or out_bc, 160)}")
    else:
        blood_archive_ok = _check_wrathbk1_archive(blood_archive, "blood_archive", blood_errors)

    # 4. Blood refuses overwrite without --replace.
    if blood_archive_ok:
        rc_ow, out_ow, err_ow = run_cmd(
            [str(blood_wrathd), "backup", "create", "--config", str(src_cfg), "--output", str(blood_archive)],
            env=env_ok,
            cwd=src_dir,
            timeout=20.0,
        )
        data["blood_overwrite_rc"] = rc_ow
        if rc_ow == 0:
            blood_errors.append(f"blood backup create overwrote existing archive without --replace: {_short(out_ow or err_ow, 100)}")

    # 5. Blood backup verify (good + wrong passphrase) and list.
    if blood_archive_ok:
        rc_bv, out_bv, err_bv = run_cmd(
            [str(blood_wrathd), "backup", "verify", "--archive", str(blood_archive)],
            env=env_ok,
            cwd=src_dir,
            timeout=30.0,
        )
        data["blood_verify_rc"] = rc_bv
        if rc_bv != 0:
            blood_errors.append(f"blood backup verify failed (rc={rc_bv}): {_short(err_bv or out_bv, 160)}")

        env_wrong = dict(env_ok)
        env_wrong["WRATH_BACKUP_PASSPHRASE"] = "wrong-secret-backup-pass-999"
        rc_bw, _out_bw, _err_bw = run_cmd(
            [str(blood_wrathd), "backup", "verify", "--archive", str(blood_archive)],
            env=env_wrong,
            cwd=src_dir,
            timeout=30.0,
        )
        data["blood_verify_wrong_rc"] = rc_bw
        if rc_bw == 0:
            blood_errors.append("blood backup verify accepted wrong passphrase")

        rc_bl, out_bl, err_bl = run_cmd(
            [str(blood_wrathd), "backup", "list", "--dir", str(archives_dir)],
            env=env_ok,
            cwd=src_dir,
            timeout=15.0,
        )
        data["blood_list_rc"] = rc_bl
        if rc_bl != 0 or "blood.wrathbak" not in out_bl:
            blood_errors.append(f"blood backup list failed/missing blood.wrathbak (rc={rc_bl}): {_short(out_bl or err_bl, 140)}")

    # 6. Cross-engine verification with Rust wrathd (if backup subcommand is supported).
    rc_rh, out_rh, err_rh = run_cmd([str(rust_wrathd), "backup", "--help"], env=env_ok, cwd=src_dir, timeout=10.0)
    rust_has_backup = rc_rh == 0 and "verify" in (out_rh + err_rh).lower()
    data["rust_has_backup"] = rust_has_backup
    if not rust_has_backup:
        blood_ok = not blood_errors
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail="skip (Rust wrathd has no backup verify)",
            blood_detail="WRATHBK1 create/verify/list ok" if blood_ok else "; ".join(blood_errors[:2]),
            diff_detail="ok (blood-only)" if blood_ok else "; ".join(blood_errors[:2]),
            blood_errors=blood_errors,
            blood_data=data,
            rust_skipped=True,
        )

    # 6a. Rust verifies Blood's archive.
    if blood_archive_ok:
        rc_rv, out_rv, err_rv = run_cmd(
            [str(rust_wrathd), "backup", "verify", "--archive", str(blood_archive)],
            env=env_ok,
            cwd=src_dir,
            timeout=30.0,
        )
        data["rust_verify_blood_rc"] = rc_rv
        if rc_rv != 0:
            blood_errors.append(f"rust backup verify rejected blood archive (rc={rc_rv}): {_short(err_rv or out_rv, 160)}")

    # 6b. Rust creates an archive -> Blood verifies it.
    rc_rc, out_rc, err_rc = run_cmd(
        [str(rust_wrathd), "--config", str(src_cfg), "backup", "create", "--output", str(rust_archive)],
        env=env_ok,
        cwd=src_dir,
        timeout=30.0,
    )
    data["rust_create_rc"] = rc_rc
    rust_archive_ok = False
    if rc_rc != 0:
        rust_errors.append(f"rust backup create failed (rc={rc_rc}): {_short(err_rc or out_rc, 160)}")
    else:
        rust_archive_ok = _check_wrathbk1_archive(rust_archive, "rust_archive", rust_errors)

    if rust_archive_ok:
        rc_bvr, out_bvr, err_bvr = run_cmd(
            [str(blood_wrathd), "backup", "verify", "--archive", str(rust_archive)],
            env=env_ok,
            cwd=src_dir,
            timeout=30.0,
        )
        data["blood_verify_rust_rc"] = rc_bvr
        if rc_bvr != 0:
            blood_errors.append(f"blood backup verify rejected rust archive (rc={rc_bvr}): {_short(err_bvr or out_bvr, 160)}")

    rust_ok = not rust_errors
    blood_ok = not blood_errors
    diff_ok = rust_ok and blood_ok
    return TestOutcome(
        test=test_name,
        rust_ok=rust_ok,
        blood_ok=blood_ok,
        diff_ok=diff_ok,
        rust_detail="WRATHBK1 create ok" if rust_ok else "; ".join(rust_errors[:2]),
        blood_detail="WRATHBK1 create/verify/list + cross-verify ok" if blood_ok else "; ".join(blood_errors[:2]),
        diff_detail="match (Blood<->Rust verify)" if diff_ok else "roundtrip mismatch",
        rust_errors=rust_errors,
        blood_errors=blood_errors,
        rust_data=data,
        blood_data=data,
    )


def run_t27_js_plugin_runtime(
    tmp_root: Path,
    blood_wrathd: Path,
    sun: MockSun,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T27: Embedded QuickJS-NG user plugin boot/mount/emit + canonical integration spec validation.

    `apps/wrathd/src/boot.blood` calls `dm_js_boot_user_plugins(state, paths.plugins_dir, now_ns)`
    directly on boot, scanning `data_dir/plugins/*/index.js` without requiring an
    `integrations/<id>.toml` file.
    """
    test_name = "T27_js_plugin_runtime"
    rust_note = "skip (Blood QuickJS-NG plugin runtime and plugins-spec check)"
    min_canonical = 34
    expected_path = "/hello-sensor/temp"
    expected_summary = "21.5 °C"
    errors: list[str] = []
    data: dict[str, Any] = {
        "plugin_path": expected_path,
        "expected_summary": expected_summary,
        "min_canonical_integrations": min_canonical,
    }
    daemon: DaemonProcess | None = None

    try:
        repo_root = THIS_DIR.parent.parent
        b_dir = tmp_root / "t27_js_plugin" / "blood"
        data_dir = b_dir / "data"
        cfg_path = b_dir / "wrath.toml"
        http_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=pick_free_port(),
            sun=sun,
            include_bridges=False,
            include_homekit=False,
        )
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)

        kit_candidates = (
            repo_root / "libs" / "wrath_plugins" / "kit.js",
            Path.cwd() / "libs" / "wrath_plugins" / "kit.js",
            Path("/usr/local/share/wrath/kit.js"),
        )
        kit_src = next((p for p in kit_candidates if p.is_file()), None)
        if kit_src is not None:
            copy_if_exists(kit_src, data_dir / "kit.js", mode=0o644)
        data["kit_js_source"] = str(kit_src) if kit_src is not None else None

        plugin_dir = data_dir / "plugins" / "hello-sensor"
        plugin_dir.mkdir(parents=True, exist_ok=True)
        plugin_script = plugin_dir / "index.js"
        plugin_src = "\n".join(
            [
                "export const spec = {",
                '  id: "hello-sensor",',
                '  profiles: { sensor: ["temperature"] },',
                "};",
                "",
                "export async function run(ctx) {",
                '  await ctx.bus.mount({ id: "temp", name: "Hello Temp", profile: "sensor" });',
                '  await ctx.bus.emit("temp", "temperature", { celsius: 21.5, unit: "C" });',
                "  await ctx.clock.sleep(60000);",
                "}",
                "",
            ]
        )
        plugin_script.write_text(plugin_src, encoding="utf-8")

        env = base_env(b_dir)
        spec_cwd = repo_root if repo_root.is_dir() else b_dir

        # 1. Start Blood wrathd with hello-sensor/index.js present and verify /v1/devices.
        daemon = DaemonProcess("blood_t27_js", blood_wrathd, cfg_path, http_port, b_dir / "wrathd.log", env)
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"blood_t27_js start failed: {_short(msg, 220)}")
            else:
                def _has_temp(dev: dict[str, Any]) -> bool:
                    return expected_summary in str(dev.get("summary") or "")

                found_dev = poll_device(daemon.base_url, expected_path, _has_temp, timeout=10.0)
                if found_dev is None:
                    log_tail = " | ".join(daemon.read_log().splitlines()[-8:])
                    data["daemon_log_tail"] = log_tail
                    errors.append(f"GET /v1/devices missing {expected_path} (log: {_short(log_tail, 180)})")
                else:
                    summary = str(found_dev.get("summary") or "")
                    dev_state = found_dev.get("state")
                    data["hello_sensor_summary"] = summary
                    data["hello_sensor_state"] = dev_state
                    if expected_summary not in summary:
                        errors.append(
                            f"{expected_path} summary expected {expected_summary!r}, got {summary!r}"
                        )
                    if isinstance(dev_state, dict) and "temperature_celsius" in dev_state:
                        temp_val = dev_state.get("temperature_celsius")
                        if not isinstance(temp_val, (int, float)) or abs(float(temp_val) - 21.5) > 1e-6:
                            errors.append(
                                f"{expected_path} state.temperature_celsius expected 21.5, got {temp_val!r}"
                            )
                if not daemon.is_alive():
                    rc_dead = daemon.proc.returncode if daemon.proc is not None else None
                    errors.append(f"blood_t27_js exited unexpectedly (rc={rc_dead})")
        finally:
            daemon.stop()

        # 2. Validate canonical integrations/*/index.js specs via `wrathd plugins-spec`.
        integ_candidates = (
            repo_root / "integrations",
            Path.cwd() / "integrations",
            Path("/usr/local/share/wrath/integrations"),
        )
        integ_dir = next((p for p in integ_candidates if p.is_dir()), None)
        data["integrations_dir"] = str(integ_dir) if integ_dir is not None else None
        valid_count = 0
        found_count = 0
        failed_specs: list[dict[str, Any]] = []

        if integ_dir is None:
            errors.append("canonical integrations directory not found")
        else:
            scripts = sorted(p for p in integ_dir.glob("*/index.js") if p.is_file())
            found_count = len(scripts)
            data["integrations_found"] = found_count
            if found_count < min_canonical:
                errors.append(
                    f"expected at least {min_canonical} canonical integrations/*/index.js, found {found_count}"
                )
            for script_path in scripts:
                integ_id = script_path.parent.name
                rc, out, err = run_cmd(
                    [str(blood_wrathd), "--data-dir", str(data_dir), "plugins-spec", str(script_path)],
                    env=env,
                    cwd=spec_cwd,
                    timeout=15.0,
                )
                if rc != 0:
                    combined = (err or out).strip()
                    failed_specs.append({"id": integ_id, "rc": rc, "error": _short(combined, 180)})
                    if "unsupported_runtime" in combined.lower():
                        break
                    continue
                try:
                    parsed = json.loads(out)
                except json.JSONDecodeError as exc:
                    failed_specs.append({"id": integ_id, "rc": rc, "error": f"invalid JSON: {exc}"})
                    continue
                spec_id = parsed.get("id") if isinstance(parsed, dict) else None
                if not isinstance(parsed, dict) or not isinstance(spec_id, str) or not spec_id.strip():
                    failed_specs.append({"id": integ_id, "rc": rc, "error": "spec missing non-empty string id"})
                    continue
                if spec_id != integ_id:
                    failed_specs.append({"id": integ_id, "rc": rc, "error": f"spec.id mismatch: {spec_id!r}"})
                    continue
                valid_count += 1

        data["integrations_valid"] = valid_count
        if failed_specs:
            data["integrations_failed"] = failed_specs
            sample = ", ".join(f"{item['id']} ({item['error']})" for item in failed_specs[:3])
            errors.append(
                f"plugins-spec failed for {len(failed_specs)}/{found_count} integration(s): {_short(sample, 240)}"
            )

        blood_ok = not errors
        blood_detail = (
            f"{expected_path}={expected_summary}, plugins-spec {valid_count}/{found_count} ok"
            if blood_ok
            else "; ".join(errors[:2])
        )
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail=blood_detail,
            diff_detail="ok (blood-only)" if blood_ok else "; ".join(errors[:2]),
            blood_errors=errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        if daemon is not None:
            daemon.stop()
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )


def run_t28_cover_schema_and_agent_grants(
    tmp_root: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    certs: TestCerts,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T28: Verify cover@1 preview payloads and imported agent principal token + grants auth."""
    test_name = "T28_cover_schema_and_agent_grants"
    rust_note = "skip (Rust has no state-import.json)"
    agent_id = "/principals/agent-test"
    agent_tok = "wrath_p_e2e_t28_agent_token_0123456789abcdef"
    wrong_tok = "wrath_p_e2e_t28_wrong_token_0123456789abcdef"
    agent_tok_hash = hashlib.sha256(agent_tok.encode("utf-8")).hexdigest()
    errors: list[str] = []
    data: dict[str, Any] = {"agent_id": agent_id}
    daemon: DaemonProcess | None = None

    try:
        hue.reset(drop_sse=True)
        time.sleep(0.1)

        b_dir = tmp_root / "t28_cover_agent_grants" / "blood"
        data_dir = b_dir / "data"
        cfg_path = b_dir / "wrath.toml"
        http_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=pick_free_port(),
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
            include_homekit=False,
            include_lutron=False,
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        # Omit seed state.db so Blood exercises the state-import.json fallback.

        grants = [
            {
                "id": "28000000-0000-4000-8000-000000000001",
                "principal": agent_id,
                "action": "request",
                "target": {"kind": "path_glob", "value": "/**"},
                "schema": {"kind": "family", "value": "switch"},
                "effect": "allow",
                "constraints": {},
            },
            {
                "id": "28000000-0000-4000-8000-000000000002",
                "principal": agent_id,
                "action": "request",
                "target": {"kind": "path_glob", "value": "/**"},
                "schema": {"kind": "family", "value": "cover"},
                "effect": "deny",
                "constraints": {},
            },
        ]
        state_import = {
            "flows_json": [],
            "scenes_json": [],
            "grants_json": [json.dumps(g, separators=(",", ":")) for g in grants],
            "thing_identities": [],
            "principals": [
                {
                    "id": agent_id,
                    "role": "agent",
                    "display_name": "E2E Agent Test",
                    "kind": "llm_agent",
                    "subscriber_class": "agent",
                    "token_hash": agent_tok_hash,
                    "revoked": False,
                }
            ],
            "energy_daily": [],
        }
        import_path = data_dir / "state-import.json"
        import_path.write_text(json.dumps(state_import, indent=2) + "\n", encoding="utf-8")
        os.chmod(import_path, 0o600)

        env = base_env(b_dir)
        daemon = DaemonProcess("blood_t28", blood_wrathd, cfg_path, http_port, b_dir / "wrathd.log", env)
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"blood_t28 start failed: {_short(msg, 200)}")
            else:
                base = daemon.base_url
                _wait_for_paths(base, {HUE_PATH_LAMP}, timeout=10.0)

                # 1. POST /v1/requests/preview on cover@1 accepts action, position, and state payloads.
                preview_results: list[dict[str, Any]] = []
                for payload in ({"action": "open"}, {"position": 1.0}, {"state": "open"}):
                    st_pv, _h, raw_pv, js_pv = http_request(
                        "POST",
                        f"{base}/v1/requests/preview",
                        token=ROOT_TOKEN,
                        body={"path": HUE_PATH_LAMP, "schema": "cover@1", "payload": payload, "deadline_ms": 5000},
                    )
                    pv_txt = raw_pv.decode("utf-8", "replace")
                    gate_obj = js_pv.get("gate") if isinstance(js_pv, dict) else None
                    gate_val = gate_obj.get("gate") if isinstance(gate_obj, dict) else None
                    preview_results.append({"payload": payload, "status": st_pv, "gate": gate_val})
                    if st_pv != 200 or "missing required field" in pv_txt.lower() or gate_val not in ("allow", "ask"):
                        errors.append(
                            f"cover@1 preview {payload} failed (status={st_pv}, gate={gate_val!r}, body={_short(pv_txt, 140)})"
                        )
                data["cover_previews"] = preview_results

                # 2. Agent token authenticates on GET /v1/grants and sees its 2 imported grants.
                st_gr, _h, raw_gr, js_gr = http_request("GET", f"{base}/v1/grants", token=agent_tok)
                gr_list = js_gr.get("grants") if isinstance(js_gr, dict) else None
                gr_principal = js_gr.get("principal") if isinstance(js_gr, dict) else None
                data["grants_status"] = st_gr
                data["grants_principal"] = gr_principal
                data["grants_count"] = len(gr_list) if isinstance(gr_list, list) else None
                if st_gr != 200 or gr_principal != agent_id or not isinstance(gr_list, list) or len(gr_list) != 2:
                    errors.append(
                        f"GET /v1/grants with agent token failed (status={st_gr}, body={_short(raw_gr.decode('utf-8', 'replace'), 160)})"
                    )

                # 3. Agent token is allowed to actuate Hue light (switch@1 -> 200) and denied cover@1 (403).
                st_sw, _h, raw_sw, _js_sw = http_request(
                    "POST",
                    f"{base}/v1/requests",
                    token=agent_tok,
                    body={"path": HUE_PATH_LAMP, "schema": "switch@1", "payload": {"on": True}, "deadline_ms": 5000},
                )
                data["agent_switch_status"] = st_sw
                if st_sw != 200:
                    errors.append(
                        f"agent POST /v1/requests switch@1 expected 200, got {st_sw} ({_short(raw_sw.decode('utf-8', 'replace'), 140)})"
                    )

                st_cov, _h, raw_cov, _js_cov = http_request(
                    "POST",
                    f"{base}/v1/requests",
                    token=agent_tok,
                    body={"path": HUE_PATH_LAMP, "schema": "cover@1", "payload": {"action": "open"}, "deadline_ms": 5000},
                )
                data["agent_cover_status"] = st_cov
                if st_cov != 403:
                    errors.append(
                        f"agent POST /v1/requests cover@1 expected 403, got {st_cov} ({_short(raw_cov.decode('utf-8', 'replace'), 140)})"
                    )

                # 4. Wrong token is rejected with 401.
                st_bad, _h, raw_bad, _js_bad = http_request("GET", f"{base}/v1/grants", token=wrong_tok)
                data["wrong_token_status"] = st_bad
                if st_bad != 401:
                    errors.append(
                        f"GET /v1/grants with wrong token expected 401, got {st_bad} ({_short(raw_bad.decode('utf-8', 'replace'), 140)})"
                    )
        finally:
            daemon.stop()

        blood_ok = not errors
        blood_detail = (
            "cover@1 preview ok (3/3), agent grants=2, switch=200, cover=403, wrong=401"
            if blood_ok
            else "; ".join(errors[:2])
        )
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail=blood_detail,
            diff_detail="ok (blood-only)" if blood_ok else "; ".join(errors[:2]),
            blood_errors=errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        if daemon is not None:
            daemon.stop()
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )


def run_t29_rust_mcp_against_blood(
    tmp_root: Path,
    rust_wrath_mcp: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    certs: TestCerts,
    seed_vault: Path,
    seed_state_db: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T29: Run real Rust wrath-mcp against LAN-bound Blood wrathd with WRATH_AGENT_TOKEN and deny_tainted_llm grants."""
    test_name = "T29_rust_mcp_against_blood"
    rust_note = "cross-binary (Rust wrath-mcp -> Blood wrathd)"
    agent_id = "/principals/agent-test"
    agent_tok = "wrath_p_e2e_t29_agent_token_0123456789abcdef"
    agent_tok_hash = hashlib.sha256(agent_tok.encode("utf-8")).hexdigest()
    errors: list[str] = []
    data: dict[str, Any] = {"agent_id": agent_id}
    daemon: DaemonProcess | None = None

    try:
        hue.reset(drop_sse=True)
        time.sleep(0.1)

        b_dir = tmp_root / "t29_rust_mcp_against_blood" / "blood"
        data_dir = b_dir / "data"
        cfg_path = b_dir / "wrath.toml"
        http_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=pick_free_port(),
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
            include_homekit=False,
            include_lutron=False,
        )
        # Bind on 0.0.0.0 so Blood wrathd treats HTTP requests as non-loopback (LAN) like production.
        cfg_text = cfg_path.read_text(encoding="utf-8")
        cfg_path.write_text(
            cfg_text.replace(f'bind_addr = "127.0.0.1:{http_port}"', f'bind_addr = "0.0.0.0:{http_port}"', 1),
            encoding="utf-8",
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
        # Omit seed state.db so Blood exercises the state-import.json fallback.

        grants = [
            {
                "id": "29000000-0000-4000-8000-000000000001",
                "principal": agent_id,
                "action": "receive",
                "target": {"kind": "path_glob", "value": "/**"},
                "schema": {"kind": "any"},
                "effect": "allow",
                "constraints": {},
            },
            {
                "id": "29000000-0000-4000-8000-000000000002",
                "principal": agent_id,
                "action": "request",
                "target": {"kind": "path_glob", "value": "/**"},
                "schema": {"kind": "family", "value": "switch"},
                "effect": "allow",
                "constraints": {"max_hops": 4, "deny_tainted_llm": True},
            },
            {
                "id": "29000000-0000-4000-8000-000000000003",
                "principal": agent_id,
                "action": "request",
                "target": {"kind": "path_glob", "value": "/**"},
                "schema": {"kind": "family", "value": "brightness"},
                "effect": "allow",
                "constraints": {"max_hops": 4, "deny_tainted_llm": True},
            },
            {
                "id": "29000000-0000-4000-8000-000000000004",
                "principal": agent_id,
                "action": "request",
                "target": {"kind": "path_glob", "value": "/**"},
                "schema": {"kind": "family", "value": "cover"},
                "effect": "deny",
                "constraints": {},
            },
        ]
        state_import = {
            "flows_json": [],
            "scenes_json": [],
            "grants_json": [json.dumps(g, separators=(",", ":")) for g in grants],
            "thing_identities": [],
            "principals": [
                {
                    "id": agent_id,
                    "role": "agent",
                    "display_name": "E2E Rust MCP Agent",
                    "kind": "llm_agent",
                    "subscriber_class": "agent",
                    "token_hash": agent_tok_hash,
                    "revoked": False,
                }
            ],
            "energy_daily": [],
        }
        import_path = data_dir / "state-import.json"
        import_path.write_text(json.dumps(state_import, indent=2) + "\n", encoding="utf-8")
        os.chmod(import_path, 0o600)

        env = base_env(b_dir)
        daemon = DaemonProcess("blood_t29", blood_wrathd, cfg_path, http_port, b_dir / "wrathd.log", env)
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"blood_t29 start failed: {_short(msg, 200)}")
            else:
                base = daemon.base_url
                _wait_for_paths(base, {HUE_PATH_LAMP}, timeout=10.0)

                # 1. Verify GET /v1/grants matches Rust GrantsResponse wire schema.
                st_gr, _h, raw_gr, js_gr = http_request("GET", f"{base}/v1/grants", token=agent_tok)
                if st_gr != 200 or not isinstance(js_gr, dict):
                    errors.append(f"GET /v1/grants failed (status={st_gr}, body={_short(raw_gr.decode('utf-8', 'replace'), 180)})")
                else:
                    for key, want in (
                        ("role", "agent"),
                        ("kind", "llm_agent"),
                        ("subscriber_class", "agent"),
                        ("critical_rule", "never"),
                        ("principal", agent_id),
                    ):
                        if js_gr.get(key) != want:
                            errors.append(f"GET /v1/grants {key}={js_gr.get(key)!r}, expected {want!r}")
                    gr_list = js_gr.get("grants")
                    if not isinstance(gr_list, list) or len(gr_list) != 4:
                        errors.append(f"GET /v1/grants count={len(gr_list) if isinstance(gr_list, list) else None}, expected 4")
                    else:
                        actions = sorted(str(g.get("action")) for g in gr_list if isinstance(g, dict))
                        if "receive" not in actions:
                            errors.append(f"GET /v1/grants missing 'receive' action: {actions}")
                        for g in gr_list:
                            if not isinstance(g, dict):
                                continue
                            if not g.get("created_at"):
                                errors.append("GET /v1/grants emitted empty created_at")
                                break
                            if not str(g.get("issued_by", "")).startswith("/"):
                                errors.append(f"GET /v1/grants invalid issued_by={g.get('issued_by')!r}")
                                break

                # 2. Run real Rust wrath-mcp against Blood wrathd: initialize + tools/list + home_status.
                mcp_home = b_dir / "mcp_home"
                mcp_home.mkdir(parents=True, exist_ok=True)
                mcp_env = {
                    "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                    "HOME": str(mcp_home),
                    "LANG": os.environ.get("LANG", "C.UTF-8"),
                    "TZ": "UTC",
                    "WRATH_AGENT_TOKEN": agent_tok,
                }
                proc = subprocess.Popen(
                    [str(rust_wrath_mcp), "--url", base],
                    env=mcp_env,
                    cwd=str(mcp_home),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                assert proc.stdin is not None and proc.stdout is not None
                responses: dict[Any, dict[str, Any]] = {}
                try:
                    msgs = [
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "clientInfo": {"name": "wrath-t29", "version": "1.0"},
                            },
                        },
                        {"jsonrpc": "2.0", "method": "notifications/initialized"},
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "home_status", "arguments": {}}},
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "get_device", "arguments": {"device": "Reading Lamp"}},
                        },
                        {
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {
                                "name": "control_device",
                                "arguments": {"device": "Reading Lamp", "action": "turn_on", "dry_run": True},
                            },
                        },
                    ]
                    for m in msgs:
                        proc.stdin.write((json.dumps(m) + "\n").encode("utf-8"))
                    proc.stdin.flush()

                    deadline = time.monotonic() + 15.0
                    fd = proc.stdout.fileno()
                    buf = bytearray()
                    eof = False
                    while time.monotonic() < deadline and not ({1, 2, 3, 4, 5} <= set(responses.keys())):
                        wait_s = min(0.2, max(0.0, deadline - time.monotonic()))
                        ready, _, _ = select.select([fd], [], [], wait_s)
                        if ready:
                            chunk = os.read(fd, 65536)
                            if not chunk:
                                eof = True
                            else:
                                buf.extend(chunk)
                        nl = buf.find(b"\n")
                        while nl != -1:
                            line = bytes(buf[:nl]).decode("utf-8", errors="replace").strip()
                            del buf[: nl + 1]
                            if line:
                                try:
                                    parsed = json.loads(line)
                                    if isinstance(parsed, dict) and "id" in parsed:
                                        responses[parsed["id"]] = parsed
                                except json.JSONDecodeError:
                                    pass
                            nl = buf.find(b"\n")
                        if eof or (proc.poll() is not None and not ready and not select.select([fd], [], [], 0.05)[0]):
                            break
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3.0)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=2.0)

                stderr_txt = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr is not None else ""
                data["mcp_stderr"] = _short(stderr_txt, 240)
                data["mcp_ids"] = sorted(responses.keys())
                def _mcp_tool_json(resp: dict[str, Any] | None) -> dict[str, Any] | None:
                    if not (isinstance(resp, dict) and isinstance(resp.get("result"), dict)):
                        return None
                    content = resp["result"].get("content")
                    if not (isinstance(content, list) and content and isinstance(content[0], dict)):
                        return None
                    txt = content[0].get("text")
                    if not isinstance(txt, str):
                        return None
                    try:
                        val = json.loads(txt)
                    except json.JSONDecodeError:
                        return None
                    return val if isinstance(val, dict) else None

                r1, r2, r3 = responses.get(1), responses.get(2), responses.get(3)
                r4, r5 = responses.get(4), responses.get(5)
                if not (isinstance(r1, dict) and "result" in r1 and "error" not in r1):
                    errors.append(f"rust wrath-mcp initialize failed: resp={_short(str(r1), 160)} stderr={_short(stderr_txt, 160)}")
                if not (isinstance(r2, dict) and isinstance(r2.get("result"), dict) and isinstance(r2["result"].get("tools"), list)):
                    errors.append(f"rust wrath-mcp tools/list failed: resp={_short(str(r2), 160)}")
                if not (
                    isinstance(r3, dict)
                    and isinstance(r3.get("result"), dict)
                    and "error" not in r3
                    and not r3["result"].get("isError")
                ):
                    errors.append(f"rust wrath-mcp home_status failed: resp={_short(str(r3), 200)} stderr={_short(stderr_txt, 160)}")
                if not (
                    isinstance(r4, dict)
                    and isinstance(r4.get("result"), dict)
                    and "error" not in r4
                    and not r4["result"].get("isError")
                ):
                    errors.append(f"rust wrath-mcp get_device failed: resp={_short(str(r4), 200)} stderr={_short(stderr_txt, 160)}")
                else:
                    gd = _mcp_tool_json(r4)
                    can = gd.get("can") if isinstance(gd, dict) else None
                    data["mcp_get_device_can"] = can
                    if not isinstance(can, list) or "turn_on" not in can or "set_brightness" not in can:
                        errors.append(f"rust wrath-mcp get_device(Reading Lamp) can={can!r}, expected turn_on and set_brightness")
                if not (
                    isinstance(r5, dict)
                    and isinstance(r5.get("result"), dict)
                    and "error" not in r5
                ):
                    errors.append(f"rust wrath-mcp control_device(dry_run) failed: resp={_short(str(r5), 200)} stderr={_short(stderr_txt, 160)}")
                else:
                    cd = _mcp_tool_json(r5)
                    cd_code = cd.get("code") if isinstance(cd, dict) else None
                    data["mcp_control_dry_run"] = cd
                    if cd_code == "unsupported_action_for_device" or r5["result"].get("isError"):
                        errors.append(f"rust wrath-mcp control_device(Reading Lamp, turn_on, dry_run) failed: body={_short(str(cd or r5), 200)}")

                # 3. Non-loopback (0.0.0.0-bound) agent requests under deny_tainted_llm=true.
                for schema, payload in (
                    ("switch@1", {"on": True}),
                    ("brightness@1", {"level": 0.10}),
                    ("brightness.request@1", {"level": 10}),
                ):
                    st_r, _h, raw_r, _js_r = http_request(
                        "POST",
                        f"{base}/v1/requests",
                        token=agent_tok,
                        body={"path": HUE_PATH_LAMP, "schema": schema, "payload": payload, "deadline_ms": 5000},
                    )
                    if st_r != 200:
                        errors.append(
                            f"LAN agent {schema} {payload} expected 200, got {st_r} ({_short(raw_r.decode('utf-8', 'replace'), 140)})"
                        )

                st_cov, _h, raw_cov, _js_cov = http_request(
                    "POST",
                    f"{base}/v1/requests",
                    token=agent_tok,
                    body={"path": HUE_PATH_LAMP, "schema": "cover@1", "payload": {"action": "open"}, "deadline_ms": 5000},
                )
                if st_cov != 403:
                    errors.append(f"LAN agent cover@1 expected 403, got {st_cov} ({_short(raw_cov.decode('utf-8', 'replace'), 140)})")

                st_taint, _h, raw_taint, js_taint = http_request(
                    "POST",
                    f"{base}/v1/requests",
                    token=agent_tok,
                    body={
                        "path": HUE_PATH_LAMP,
                        "schema": "switch@1",
                        "payload": {"on": True},
                        "caused_by": "99999999-9999-4999-8999-999999999999",
                        "deadline_ms": 5000,
                    },
                )
                taint_code = js_taint.get("error", {}).get("code") if isinstance(js_taint, dict) and isinstance(js_taint.get("error"), dict) else None
                if st_taint != 403 or taint_code != "tainted_causal_chain":
                    errors.append(
                        f"tainted caused_by expected 403 tainted_causal_chain, got {st_taint} ({_short(raw_taint.decode('utf-8', 'replace'), 140)})"
                    )
        finally:
            daemon.stop()

        blood_ok = not errors
        blood_detail = (
            "rust wrath-mcp ok (init+list+home_status+get_device+control_device), LAN deny_tainted_llm switch/brightness/brightness.request=200, cover=403, tainted=403"
            if blood_ok
            else "; ".join(errors[:2])
        )
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail=blood_detail,
            diff_detail="ok (cross-binary)" if blood_ok else "; ".join(errors[:2]),
            blood_errors=errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        if daemon is not None:
            daemon.stop()
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )



def run_t30_true_dropin_rust_to_blood_to_rust(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    lutron: MockLutronServer,
    certs: TestCerts,
    startup_timeout: float,
) -> TestOutcome:
    """T30: True drop-in Rust -> Blood -> Blood -> Rust on the exact same data_dir with no state-import.json."""
    test_name = "T30_true_dropin_rust_to_blood_to_rust"
    rust_errors: list[str] = []
    blood_errors: list[str] = []
    diff_errors: list[str] = []
    data: dict[str, Any] = {}

    t30_dir = tmp_root / "t30_true_dropin"
    data_dir = t30_dir / "data"
    cfg_path = t30_dir / "wrath.toml"
    core_integrations = ("hue", "lutron", "homekit", "sun")
    stray_files = ("history.jsonl", "state-import.json", "automation-state.json")
    sqlite_damage_markers = (
        "sqlite error",
        "sqlite_corrupt",
        "database disk image is malformed",
        "failed to open state",
        "failed to list thing",
        "failed to load flow",
        "failed to load scene",
        "invalid persisted thing",
        "corrupt",
    )

    def _write_cfg(http_port: int, hk_port: int) -> None:
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=hk_port,
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
            include_homekit=True,
            include_lutron=True,
            extra_toml=f'[recorder]\nenabled = true\ndb_path = "{data_dir / "recorder.db"}"\n',
        )

    def _check_integrations(base_url: str, label: str, errs: list[str]) -> dict[str, str]:
        st, _h, raw, js = http_request("GET", f"{base_url}/v1/integrations", token=ROOT_TOKEN)
        states: dict[str, str] = {}
        if st != 200 or not isinstance(js, dict) or not isinstance(js.get("integrations"), list):
            errs.append(f"{label} GET /v1/integrations status={st} body={_short(raw.decode('utf-8', 'replace'), 140)}")
            return states
        for item in js["integrations"]:
            if isinstance(item, dict) and item.get("id"):
                states[str(item["id"])] = str(item.get("state") or "")
        for cid in core_integrations:
            if states.get(cid) != "running":
                errs.append(f"{label} integration {cid}={states.get(cid)!r}, expected 'running'")
        for iid, sval in sorted(states.items()):
            if sval != "running":
                errs.append(f"{label} integration {iid}={sval!r}, expected 'running'")
        return states

    def _collect_device_uuids(base_url: str, label: str, errs: list[str]) -> dict[str, str]:
        st_d, devs, raw_d = fetch_devices(base_url)
        out: dict[str, str] = {}
        if st_d != 200:
            errs.append(f"{label} GET /v1/devices status={st_d} body={_short(raw_d, 140)}")
        else:
            for d in devs:
                if not isinstance(d, dict):
                    continue
                p = str(d.get("path") or "")
                did = str(d.get("id") or "").split("#", 1)[0]
                if p and did and (p.startswith("/hue/") or p.startswith("/lutron/") or p.startswith("/astronomy/sun")):
                    out[p] = did
        st_p, _h, _r, p_js = http_request("GET", f"{base_url}/v1/paths", token=ROOT_TOKEN)
        if st_p == 200 and isinstance(p_js, dict) and isinstance(p_js.get("paths"), list):
            for item in p_js["paths"]:
                if not isinstance(item, dict):
                    continue
                p = str(item.get("primary_path") or item.get("path") or "")
                tid = str(item.get("thing_id") or item.get("id") or "").split("#", 1)[0]
                if p == "/astronomy/sun" and tid and UUID_RE.match(tid) and p not in out:
                    out[p] = tid
        return out

    def _read_config_number(base_url: str, label: str, errs: list[str]) -> int | None:
        st, _h, raw, js = http_request("GET", f"{base_url}/v1/integrations/homekit/pairing", token=ROOT_TOKEN)
        if st != 200 or not isinstance(js, dict):
            errs.append(f"{label} GET /v1/integrations/homekit/pairing status={st} body={_short(raw.decode('utf-8', 'replace'), 140)}")
            return None
        cn = js.get("config_number")
        if isinstance(cn, int) and not isinstance(cn, bool) and cn >= 1:
            return cn
        errs.append(f"{label} GET /v1/integrations/homekit/pairing missing valid config_number: {cn!r}")
        return None

    def _check_damage(log_text: str) -> list[str]:
        hits = list(_find_vault_error_matches(log_text))
        lower = log_text.lower()
        for pat in sqlite_damage_markers:
            if pat in lower and pat not in hits:
                hits.append(pat)
        return hits

    def _check_no_stray_files(stage: str, errs: list[str]) -> None:
        found = [name for name in stray_files if (data_dir / name).exists()]
        if found:
            errs.append(f"{stage} created stray file(s): {found}")

    try:
        t30_dir.mkdir(parents=True, exist_ok=True)
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        time.sleep(0.1)

        r1_http = pick_free_port()
        r1_hk = pick_free_port()
        _write_cfg(r1_http, r1_hk)
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        env = base_env(t30_dir)

        rc_m, out_m, err_m = run_cmd(
            [
                str(rust_wrathd),
                "--config",
                str(cfg_path),
                "access",
                "mint",
                "--id",
                "/principals/assistant",
                "--role",
                "agent",
                "--name",
                "Assistant",
                "--json",
            ],
            env=env,
            cwd=t30_dir,
        )
        if rc_m != 0:
            rust_errors.append(f"rust1 access mint failed (rc={rc_m}): {_short(err_m or out_m, 160)}")
            return TestOutcome(test_name, False, False, False, rust_errors[0], "blocked", "skipped", rust_errors, blood_errors, data)
        agent_token = str((json.loads(out_m) or {}).get("bearer_token") or "")
        if not agent_token:
            rust_errors.append("rust1 access mint returned empty bearer_token")
            return TestOutcome(test_name, False, False, False, rust_errors[0], "blocked", "skipped", rust_errors, blood_errors, data)

        # Step 1: Boot real Rust wrathd on fresh data_dir.
        r1_uuids: dict[str, str] = {}
        r1 = DaemonProcess("rust1_t30", rust_wrathd, cfg_path, r1_http, t30_dir / "rust1.log", env)
        try:
            r1.start()
            ok, msg = r1.wait_ready(timeout=startup_timeout)
            if not ok:
                rust_errors.append(f"rust1 start failed: {_short(msg, 200)}")
            else:
                r1.wait_discovery(min_devices=5, timeout=10.0)
                time.sleep(1.5)
                data["rust1_integrations"] = _check_integrations(r1.base_url, "rust1", rust_errors)
                r1_uuids = _collect_device_uuids(r1.base_url, "rust1", rust_errors)
                data["rust1_uuid_count"] = len(r1_uuids)
                if not r1_uuids:
                    rust_errors.append("rust1 reported 0 Hue/Lutron/Sun device UUIDs")
                clean, rc = r1.stop_sigterm(timeout=8.0)
                if not clean:
                    rust_errors.append(f"rust1 did not exit cleanly on SIGTERM (rc={rc})")
        finally:
            r1.stop()

        for req_file in ("state.db", "recorder.db", "vault.bin"):
            if not (data_dir / req_file).exists():
                rust_errors.append(f"rust1 did not create {req_file}")
        if not (data_dir / "config" / "rooms.toml").exists():
            rust_errors.append("rust1 missing config/rooms.toml")
        if rust_errors:
            return TestOutcome(test_name, False, False, False, "; ".join(rust_errors[:2]), "blocked", "rust1 failed", rust_errors, blood_errors, data)

        # Seed a complex Rust FlowSpec (day_of_week + time condition) and SceneSpec (with capture_provenance)
        # into Rust's state.db before switching to Blood to prove lossless toggle & rollback.
        seeded_flow_id = "t30-weekday-morning"
        seeded_flow_spec: dict[str, Any] = {
            "id": seeded_flow_id,
            "name": "Weekday Morning",
            "enabled": True,
            "trigger_route": {
                "filter": {
                    "target": {"kind": "exact_path", "value": "/adapters/clock/minute"},
                    "schema": {"kind": "exact", "value": "clock.tick@1"},
                    "include_retained": False,
                },
            },
            "filter_predicates": [
                {"op": "day_of_week", "days": ["mon", "tue", "wed", "thu", "fri"], "timezone": {"kind": "utc"}},
                {"op": "time_of_day", "hour": 7, "minute": 30, "timezone": {"kind": "utc"}},
            ],
            "transform": {"kind": "identity"},
            "conditions": [
                {
                    "kind": "time",
                    "predicate": {
                        "op": "time_of_day",
                        "hour": 6,
                        "minute": 0,
                        "end_hour": 12,
                        "end_minute": 0,
                        "timezone": {"kind": "utc"},
                    },
                }
            ],
            "emit_actions": [
                {
                    "kind": "emit_request",
                    "target_path": HUE_PATH_LAMP,
                    "schema": "switch@1",
                    "payload_override": {"on": True},
                }
            ],
        }
        seeded_scene_id = "t30-tainted-scene"
        seeded_scene_spec: dict[str, Any] = {
            "id": seeded_scene_id,
            "name": "Tainted Scene",
            "entries": [
                {
                    "target_path": HUE_PATH_LAMP,
                    "schema": "switch@1",
                    "payload": {"on": True},
                    "provenance": {
                        "origin": "llm_derived",
                        "tainted_by_external": True,
                        "llm_derived": True,
                    },
                }
            ],
            "captured_at": "2026-12-22T00:00:00Z",
            "captured_by": "/principals/assistant",
            "capture_provenance": {
                "origin": "llm_derived",
                "tainted_by_external": True,
                "llm_derived": True,
            },
        }
        conn_seed = sqlite3.connect(str(data_dir / "state.db"))
        try:
            conn_seed.execute(
                "INSERT INTO flows (flow_id, spec_json, enabled, updated_at) VALUES (?, ?, 1, ?)",
                (seeded_flow_id, json.dumps(seeded_flow_spec), "2026-12-22T00:00:00Z"),
            )
            conn_seed.execute(
                "INSERT INTO scenes (scene_id, spec_json, updated_at) VALUES (?, ?, ?)",
                (seeded_scene_id, json.dumps(seeded_scene_spec), "2026-12-22T00:00:00Z"),
            )
            conn_seed.commit()
        finally:
            conn_seed.close()

        # Step 2: Boot Blood wrathd directly on the exact same data_dir (NO deletions, NO state-import.json).
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        time.sleep(0.1)
        b1_http = pick_free_port()
        b1_hk = pick_free_port()
        _write_cfg(b1_http, b1_hk)
        b1_cn: int | None = None
        b1 = DaemonProcess("blood1_t30", blood_wrathd, cfg_path, b1_http, t30_dir / "blood1.log", env)
        try:
            b1.start()
            ok, msg = b1.wait_ready(timeout=startup_timeout)
            if not ok:
                blood_errors.append(f"blood1 start failed: {_short(msg, 200)}")
            else:
                b1_started = time.monotonic()
                b1.wait_discovery(min_devices=5, timeout=10.0)
                # Wait past the 5 s HomeKit startup settle so initial sync writes c# and topology_hash once.
                remain = 6.2 - (time.monotonic() - b1_started)
                if remain > 0:
                    time.sleep(remain)
                data["blood1_integrations"] = _check_integrations(b1.base_url, "blood1", blood_errors)
                b1_uuids = _collect_device_uuids(b1.base_url, "blood1", blood_errors)
                data["blood1_uuid_count"] = len(b1_uuids)
                for p, want_id in sorted(r1_uuids.items()):
                    got_id = b1_uuids.get(p)
                    if got_id != want_id:
                        blood_errors.append(f"blood1 UUID mismatch for {p}: got={got_id!r} want={want_id!r}")

                valid_sub_classes = frozenset(("standard", "storage", "agent"))
                valid_kinds = frozenset(("human", "adapter", "external_untrusted", "llm_agent"))
                for g_label, g_tok in (("agent", agent_token), ("root", ROOT_TOKEN)):
                    st_gr, _h, raw_gr, js_gr = http_request("GET", f"{b1.base_url}/v1/grants", token=g_tok)
                    data[f"blood1_grants_{g_label}_status"] = st_gr
                    if st_gr != 200 or not isinstance(js_gr, dict):
                        blood_errors.append(f"blood1 GET /v1/grants ({g_label}) status={st_gr} body={_short(raw_gr.decode('utf-8', 'replace'), 160)}")
                        continue
                    top_p = js_gr.get("principal")
                    if not isinstance(top_p, str) or not top_p.startswith("/"):
                        blood_errors.append(f"blood1 GET /v1/grants ({g_label}) principal={top_p!r} missing leading '/'")
                    sc_val = js_gr.get("subscriber_class")
                    if sc_val is not None and sc_val not in valid_sub_classes:
                        blood_errors.append(f"blood1 GET /v1/grants ({g_label}) invalid subscriber_class={sc_val!r}")
                    kd_val = js_gr.get("kind")
                    if kd_val is not None and kd_val not in valid_kinds:
                        blood_errors.append(f"blood1 GET /v1/grants ({g_label}) invalid kind={kd_val!r}")
                    g_list = js_gr.get("grants")
                    if not isinstance(g_list, list):
                        blood_errors.append(f"blood1 GET /v1/grants ({g_label}) grants is not a list")
                    else:
                        for g_item in g_list:
                            if not isinstance(g_item, dict):
                                continue
                            gp = g_item.get("principal")
                            if not isinstance(gp, str) or not gp.startswith("/"):
                                blood_errors.append(f"blood1 GET /v1/grants ({g_label}) grant.principal={gp!r} missing leading '/'")
                                break
                            if g_item.get("action") == "admin":
                                blood_errors.append(f"blood1 GET /v1/grants ({g_label}) emitted unsupported action 'admin'")
                                break
                    if g_label == "agent":
                        for key, want in (
                            ("role", "agent"),
                            ("kind", "llm_agent"),
                            ("subscriber_class", "agent"),
                            ("critical_rule", "never"),
                        ):
                            if js_gr.get(key) != want:
                                blood_errors.append(f"blood1 GET /v1/grants {key}={js_gr.get(key)!r}, expected {want!r}")
                data["blood1_grants_status"] = data.get("blood1_grants_agent_status")

                # Verify SSE Connected control frame principal starts with '/'.
                for sse_label, sse_tok in (("root", ROOT_TOKEN), ("agent", agent_token)):
                    sse_c = SseClient("127.0.0.1", b1_http, "/v1/events?include_retained=false&path_glob=%2F**&schema=*", sse_tok)
                    try:
                        sse_st = sse_c.connect()
                        if sse_st != 200:
                            blood_errors.append(f"blood1 SSE ({sse_label}) connect status={sse_st} err={sse_c.error}")
                        else:
                            conn_principal: list[Any] = []
                            def _got_conn(frames: list[SseFrame]) -> bool:
                                for f in frames:
                                    if f.event == "control":
                                        try:
                                            obj = json.loads(f.data)
                                        except json.JSONDecodeError:
                                            continue
                                        if isinstance(obj, dict) and obj.get("type") == "connected":
                                            conn_principal.append(obj.get("principal"))
                                            return True
                                return False
                            if not sse_c.wait_for(_got_conn, timeout=4.0):
                                blood_errors.append(f"blood1 SSE ({sse_label}) missing connected frame")
                            elif not conn_principal or not isinstance(conn_principal[0], str) or not conn_principal[0].startswith("/"):
                                blood_errors.append(f"blood1 SSE ({sse_label}) connected principal={conn_principal[0] if conn_principal else None!r} missing leading '/'")
                    finally:
                        sse_c.close()

                # Toggle the seeded complex Rust flow via Blood PATCH /v1/routines/{id}.
                st_tf, _h, raw_tf, _js_tf = http_request(
                    "PATCH",
                    f"{b1.base_url}/v1/routines/{seeded_flow_id}",
                    token=ROOT_TOKEN,
                    body={"enabled": False},
                )
                data["blood1_toggle_flow_status"] = st_tf
                if st_tf != 200:
                    blood_errors.append(f"blood1 PATCH /v1/routines/{seeded_flow_id} status={st_tf} body={_short(raw_tf.decode('utf-8', 'replace'), 140)}")

                b1_cn = _read_config_number(b1.base_url, "blood1", blood_errors)
                data["blood1_config_number"] = b1_cn
                _check_no_stray_files("blood1", blood_errors)

                st_rm, _h, raw_rm, _js_rm = http_request(
                    "POST",
                    f"{b1.base_url}/v1/rooms",
                    token=ROOT_TOKEN,
                    body={"name": "Sunroom"},
                )
                data["blood1_create_room_status"] = st_rm
                if st_rm not in (200, 201):
                    blood_errors.append(f"blood1 POST /v1/rooms Sunroom status={st_rm} body={_short(raw_rm.decode('utf-8', 'replace'), 140)}")

                clean, rc = b1.stop_sigterm(timeout=8.0)
                if not clean:
                    blood_errors.append(f"blood1 did not exit cleanly on SIGTERM (rc={rc})")
        finally:
            b1.stop()

        _check_no_stray_files("blood1-after-stop", blood_errors)
        b1_dmg = _check_damage(b1.read_log())
        if b1_dmg:
            blood_errors.append(f"blood1 logs contain damage markers: {b1_dmg}")

        if (data_dir / "recorder.db").exists():
            conn_rec = sqlite3.connect(str(data_dir / "recorder.db"))
            try:
                for tbl in ("recorded_events", "statistics_series", "energy_daily"):
                    has_tbl = conn_rec.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (tbl,),
                    ).fetchone()
                    if not has_tbl:
                        continue
                    bad_row = conn_rec.execute(
                        f"SELECT thing_id FROM {tbl} WHERE thing_id != '' AND instr(thing_id, '#') = 0 LIMIT 1"
                    ).fetchone()
                    if bad_row is not None:
                        blood_errors.append(f"recorder.db {tbl} has thing_id without '#': {bad_row[0]!r}")
            finally:
                conn_rec.close()

        # Step 3: Warm-restart Blood a second time and assert HomeKit c# did NOT bump.
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        time.sleep(0.1)
        b2_http = pick_free_port()
        b2_hk = pick_free_port()
        _write_cfg(b2_http, b2_hk)
        b2_cn: int | None = None
        b2 = DaemonProcess("blood2_t30", blood_wrathd, cfg_path, b2_http, t30_dir / "blood2.log", env)
        try:
            b2.start()
            ok, msg = b2.wait_ready(timeout=startup_timeout)
            if not ok:
                blood_errors.append(f"blood2 start failed: {_short(msg, 200)}")
            else:
                b2_started = time.monotonic()
                b2.wait_discovery(min_devices=5, timeout=10.0)
                remain = 6.2 - (time.monotonic() - b2_started)
                if remain > 0:
                    time.sleep(remain)
                b2_cn = _read_config_number(b2.base_url, "blood2", blood_errors)
                data["blood2_config_number"] = b2_cn
                if b1_cn is not None and b2_cn is not None and b2_cn != b1_cn:
                    blood_errors.append(f"HomeKit c# bumped across Blood warm restart: {b1_cn} -> {b2_cn}")
                _check_no_stray_files("blood2", blood_errors)
                clean, rc = b2.stop_sigterm(timeout=8.0)
                if not clean:
                    blood_errors.append(f"blood2 did not exit cleanly on SIGTERM (rc={rc})")
        finally:
            b2.stop()

        _check_no_stray_files("blood2-after-stop", blood_errors)
        b2_dmg = _check_damage(b2.read_log())
        if b2_dmg:
            blood_errors.append(f"blood2 logs contain damage markers: {b2_dmg}")

        # Step 4: Boot real Rust wrathd right back on the exact same data_dir.
        hue.reset(drop_sse=True)
        lutron.reset(drop_clients=True)
        time.sleep(0.1)
        r2_http = pick_free_port()
        r2_hk = pick_free_port()
        _write_cfg(r2_http, r2_hk)
        r2 = DaemonProcess("rust2_t30", rust_wrathd, cfg_path, r2_http, t30_dir / "rust2.log", env)
        try:
            r2.start()
            ok, msg = r2.wait_ready(timeout=startup_timeout)
            if not ok:
                diff_errors.append(f"rust2 start failed on Blood-touched data_dir: {_short(msg, 200)}")
            else:
                r2.wait_discovery(min_devices=5, timeout=10.0)
                data["rust2_integrations"] = _check_integrations(r2.base_url, "rust2", diff_errors)
                st_rooms, _h, raw_rooms, rooms_js = http_request("GET", f"{r2.base_url}/v1/rooms", token=ROOT_TOKEN)
                room_names: list[str] = []
                if st_rooms == 200 and isinstance(rooms_js, dict) and isinstance(rooms_js.get("rooms"), list):
                    for rm in rooms_js["rooms"]:
                        if isinstance(rm, dict) and rm.get("name"):
                            room_names.append(str(rm["name"]))
                else:
                    diff_errors.append(f"rust2 GET /v1/rooms status={st_rooms} body={_short(raw_rooms.decode('utf-8', 'replace'), 140)}")
                data["rust2_rooms"] = sorted(room_names)
                if "Sunroom" not in room_names:
                    diff_errors.append(f"rust2 missing Blood-created room 'Sunroom' (rooms={sorted(room_names)})")
                clean, rc = r2.stop_sigterm(timeout=8.0)
                if not clean:
                    diff_errors.append(f"rust2 did not exit cleanly on SIGTERM (rc={rc})")
        finally:
            r2.stop()

        r2_dmg = _check_damage(r2.read_log())
        data["rust2_damage_markers"] = r2_dmg
        if r2_dmg:
            diff_errors.append(f"rust2 logs contain vault/sqlite/damage markers: {r2_dmg}")

        # Verify seeded FlowSpec (only enabled flipped) and SceneSpec (with capture_provenance) survived Blood -> Rust intact.
        conn_chk = sqlite3.connect(str(data_dir / "state.db"))
        try:
            f_row = conn_chk.execute(
                "SELECT spec_json, enabled FROM flows WHERE flow_id = ?",
                (seeded_flow_id,),
            ).fetchone()
            if f_row is None:
                diff_errors.append(f"state.db missing seeded flow {seeded_flow_id!r} after Blood -> Rust")
            else:
                got_f_spec = json.loads(f_row[0])
                want_f_spec = dict(seeded_flow_spec)
                want_f_spec["enabled"] = False
                if got_f_spec != want_f_spec or int(f_row[1]) != 0:
                    diff_errors.append(
                        f"seeded flow spec/enabled mutated: enabled={f_row[1]!r} got={_short(got_f_spec, 180)} want={_short(want_f_spec, 180)}"
                    )
            s_row = conn_chk.execute(
                "SELECT spec_json FROM scenes WHERE scene_id = ?",
                (seeded_scene_id,),
            ).fetchone()
            if s_row is None:
                diff_errors.append(f"state.db missing seeded scene {seeded_scene_id!r} after Blood -> Rust")
            else:
                got_s_spec = json.loads(s_row[0])
                if got_s_spec != seeded_scene_spec:
                    diff_errors.append(
                        f"seeded scene spec/capture_provenance mutated: got={_short(got_s_spec, 180)} want={_short(seeded_scene_spec, 180)}"
                    )
        finally:
            conn_chk.close()

        # CLI contract checks: missing config exits 2, token --raw prints bare token, bare wrathd + WRATH_CONFIG starts.
        rc_chk, out_chk, err_chk = run_cmd(
            [str(blood_wrathd), "check", "--config", "/nonexistent/wrath.toml"],
            env=env,
            cwd=t30_dir,
        )
        if rc_chk != 2:
            blood_errors.append(f"wrathd check --config /nonexistent/wrath.toml rc={rc_chk}, expected 2 ({_short(err_chk or out_chk, 120)})")

        rc_tok, out_tok, err_tok = run_cmd(
            [str(blood_wrathd), "token", "--raw", "--config", str(cfg_path)],
            env=env,
            cwd=t30_dir,
        )
        if rc_tok != 0 or out_tok.strip() != ROOT_TOKEN or len(out_tok.strip().splitlines()) != 1:
            blood_errors.append(f"wrathd token --raw rc={rc_tok} out={_short(out_tok, 100)!r} err={_short(err_tok, 100)!r}")

        b_env_http = pick_free_port()
        b_env_hk = pick_free_port()
        _write_cfg(b_env_http, b_env_hk)
        env_cfg = dict(env)
        env_cfg["WRATH_CONFIG"] = str(cfg_path)
        env_log = open(t30_dir / "blood_env.log", "wb")
        env_proc: subprocess.Popen[bytes] | None = None
        try:
            env_proc = subprocess.Popen(
                [str(blood_wrathd)],
                env=env_cfg,
                cwd=str(t30_dir),
                stdout=env_log,
                stderr=subprocess.STDOUT,
            )
            env_ok = False
            env_deadline = time.monotonic() + min(startup_timeout, 10.0)
            while time.monotonic() < env_deadline:
                if env_proc.poll() is not None:
                    break
                st_eh, _eh, _er, _ej = http_request("GET", f"http://127.0.0.1:{b_env_http}/v1/health", timeout=2.0)
                if st_eh == 200:
                    env_ok = True
                    break
                time.sleep(0.2)
            if not env_ok:
                env_log.flush()
                tail = (t30_dir / "blood_env.log").read_text(encoding="utf-8", errors="replace")[-200:]
                blood_errors.append(f"bare wrathd with WRATH_CONFIG failed to start: {tail}")
            if env_proc.poll() is None:
                env_proc.send_signal(signal.SIGTERM)
                try:
                    env_proc.wait(timeout=8.0)
                except subprocess.TimeoutExpired:
                    env_proc.kill()
                    env_proc.wait(timeout=3.0)
        finally:
            if env_proc is not None and env_proc.poll() is None:
                env_proc.kill()
                env_proc.wait(timeout=3.0)
            env_log.close()

        rust_ok = not rust_errors
        blood_ok = not blood_errors
        diff_ok = rust_ok and blood_ok and not diff_errors
        return TestOutcome(
            test=test_name,
            rust_ok=rust_ok,
            blood_ok=blood_ok,
            diff_ok=diff_ok,
            rust_detail="ok" if rust_ok else "; ".join(rust_errors[:2]),
            blood_detail=f"uuids={len(r1_uuids)}, c#={b1_cn}->{b2_cn}, 0 stray" if blood_ok else "; ".join(blood_errors[:2]),
            diff_detail="match (Sunroom intact, 4/4)" if diff_ok else "; ".join((diff_errors or blood_errors or rust_errors)[:2]),
            rust_errors=rust_errors,
            blood_errors=blood_errors + diff_errors,
            rust_data=data,
            blood_data=data,
        )
    except Exception as exc:
        return TestOutcome(
            test=test_name,
            rust_ok=False,
            blood_ok=False,
            diff_ok=False,
            rust_detail=f"exception: {exc}",
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            rust_errors=[str(exc)],
            blood_errors=[str(exc)],
            rust_data=data,
            blood_data=data,
        )

def run_t31_security_and_cutover_gates(
    tmp_root: Path,
    rust_wrathd: Path,
    blood_wrathd: Path,
    sun: MockSun,
    hue: MockHueServer,
    certs: TestCerts,
    seed_vault: Path,
    startup_timeout: float,
) -> TestOutcome:
    """T31: Wave 23 security & cutover gates on Blood wrathd (plus Rust vault list cross-check)."""
    test_name = "T31_security_and_cutover_gates"
    rust_note = "cross-binary (Blood wrathd + Rust vault list)"
    errors: list[str] = []
    data: dict[str, Any] = {}
    daemon: DaemonProcess | None = None

    api_secret_val = "t31-secret-api-key-0123456789abcdef"
    oauth_client_secret = "t31-oauth-client-secret-9876543210"
    oauth_refresh_val = "t31-oauth-refresh-token-abcdef0123"
    secret_needles = (api_secret_val, oauth_client_secret, oauth_refresh_val)

    def _check_no_secret_leak(step: str, stdout: str, stderr: str) -> None:
        combined = stdout + "\n" + stderr
        for needle in secret_needles:
            if needle in combined:
                errors.append(f"{step} leaked raw secret material to stdout/stderr")
                break

    try:
        t31_dir = tmp_root / "t31_security_cutover"
        t31_dir.mkdir(parents=True, exist_ok=True)

        # ------------------------------------------------------------------
        # Part 1: Vault CLI (init, seal-secret, seal-oauth, Blood+Rust list,
        #         and vault init refusing to overwrite without --force).
        # ------------------------------------------------------------------
        v_dir = t31_dir / "vault_cli"
        v_data = v_dir / "data"
        v_cfg = v_dir / "wrath.toml"
        _build_minimal_vault_config(v_cfg, v_data)
        v_bin = v_data / "vault.bin"
        v_env = base_env(v_dir)
        v_env["T31_API_SECRET"] = api_secret_val
        v_env["T31_OAUTH_CLIENT_SECRET"] = oauth_client_secret
        v_env["T31_OAUTH_REFRESH"] = oauth_refresh_val

        rc_vi, out_vi, err_vi = run_cmd(
            [str(blood_wrathd), "--config", str(v_cfg), "vault", "init"],
            env=v_env,
            cwd=v_dir,
        )
        data["vault_init_rc"] = rc_vi
        if rc_vi != 0 or not v_bin.is_file():
            errors.append(f"vault init (fresh) failed (rc={rc_vi}, exists={v_bin.is_file()}): {_short(err_vi or out_vi, 140)}")

        rc_ss, out_ss, err_ss = run_cmd(
            [
                str(blood_wrathd),
                "--config",
                str(v_cfg),
                "vault",
                "seal-secret",
                "--adapter",
                "/adapters/t31",
                "--name",
                "t31_api_key",
                "--kind",
                "api-key",
                "--allowed-host",
                "api.example.com",
                "--value-env",
                "T31_API_SECRET",
            ],
            env=v_env,
            cwd=v_dir,
        )
        data["vault_seal_secret_rc"] = rc_ss
        _check_no_secret_leak("vault seal-secret", out_ss, err_ss)
        if rc_ss != 0:
            errors.append(f"vault seal-secret failed (rc={rc_ss}): {_short(err_ss or out_ss, 140)}")

        rc_so, out_so, err_so = run_cmd(
            [
                str(blood_wrathd),
                "--config",
                str(v_cfg),
                "vault",
                "seal-oauth",
                "--adapter",
                "/adapters/t31",
                "--name",
                "t31_oauth",
                "--token-url",
                "https://auth.example.com/token",
                "--allowed-host",
                "api.example.com",
                "--allowed-host",
                "auth.example.com",
                "--client-id",
                "t31-client",
                "--client-secret-env",
                "T31_OAUTH_CLIENT_SECRET",
                "--refresh-token-env",
                "T31_OAUTH_REFRESH",
            ],
            env=v_env,
            cwd=v_dir,
        )
        data["vault_seal_oauth_rc"] = rc_so
        _check_no_secret_leak("vault seal-oauth", out_so, err_so)
        if rc_so != 0:
            errors.append(f"vault seal-oauth failed (rc={rc_so}): {_short(err_so or out_so, 140)}")

        want_entries = {("/adapters/t31", "t31_api_key"), ("/adapters/t31", "t31_oauth")}
        for side_lbl, binary in (("blood", blood_wrathd), ("rust", rust_wrathd)):
            rc_vl, out_vl, err_vl = run_cmd(
                [str(binary), "--config", str(v_cfg), "vault", "list"],
                env=v_env,
                cwd=v_dir,
            )
            data[f"{side_lbl}_vault_list_rc"] = rc_vl
            _check_no_secret_leak(f"{side_lbl} vault list", out_vl, err_vl)
            if rc_vl != 0:
                errors.append(f"{side_lbl} vault list failed (rc={rc_vl}): {_short(err_vl or out_vl, 140)}")
            else:
                entries, parse_err = _parse_vault_list(out_vl)
                data[f"{side_lbl}_vault_entries"] = sorted(f"{a}:{n}" for a, n in entries)
                if parse_err:
                    errors.append(f"{side_lbl} vault list parse error: {parse_err}")
                else:
                    missing = sorted(f"{a}:{n}" for a, n in (want_entries - entries))
                    if missing:
                        errors.append(f"{side_lbl} vault list missing {missing}")

        if v_bin.is_file():
            sha_before = _sha256_file(v_bin)
            rc_vo, out_vo, err_vo = run_cmd(
                [str(blood_wrathd), "--config", str(v_cfg), "vault", "init"],
                env=v_env,
                cwd=v_dir,
            )
            sha_after = _sha256_file(v_bin) if v_bin.is_file() else ""
            data["vault_init_overwrite_rc"] = rc_vo
            data["vault_init_overwrite_preserved"] = sha_before == sha_after
            if rc_vo == 0:
                errors.append(f"vault init overwrote existing vault.bin without --force (out={_short(out_vo or err_vo, 120)})")
            if sha_before != sha_after:
                errors.append("vault init modified existing vault.bin without --force")

        # ------------------------------------------------------------------
        # Part 2: Live Blood wrathd HTTP security & cutover gates.
        # ------------------------------------------------------------------
        hue.reset(drop_sse=True)
        time.sleep(0.1)

        b_dir = t31_dir / "blood"
        data_dir = b_dir / "data"
        cfg_path = b_dir / "wrath.toml"
        ui_dir = b_dir / "ui"
        ui_dir.mkdir(parents=True, exist_ok=True)
        index_bytes = b"<!doctype html><title>Wrath T31 UI</title>\n"
        (ui_dir / "index.html").write_bytes(index_bytes)
        (ui_dir / "app.js").write_bytes(b"console.log('t31');\n")

        http_port = pick_free_port()
        hk_port = pick_free_port()
        write_wrath_config(
            cfg_path=cfg_path,
            data_dir=data_dir,
            http_port=http_port,
            hk_port=hk_port,
            sun=sun,
            include_bridges=True,
            hue_base_url=hue.base_url,
            certs=certs,
            include_homekit=True,
            include_lutron=False,
        )
        write_rooms_toml(data_dir)
        write_hue_paths(data_dir)
        copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)

        env = base_env(b_dir)
        # Mint a fresh grantless agent principal via Blood CLI (role: "agent", no default receive grant).
        rc_m, out_m, err_m = run_cmd(
            [
                str(blood_wrathd),
                "--config",
                str(cfg_path),
                "access",
                "mint",
                "--id",
                "/principals/t31-agent",
                "--role",
                "agent",
                "--name",
                "T31 Agent",
                "--json",
            ],
            env=env,
            cwd=b_dir,
        )
        data["agent_mint_rc"] = rc_m
        agent_tok = ""
        if rc_m != 0:
            errors.append(f"blood access mint (agent) failed (rc={rc_m}): {_short(err_m or out_m, 140)}")
        else:
            try:
                minted = json.loads(out_m)
                agent_tok = str((minted or {}).get("bearer_token") or "")
            except json.JSONDecodeError as exc:
                errors.append(f"blood access mint returned invalid JSON: {exc}")
            if not agent_tok:
                errors.append(f"blood access mint returned empty bearer_token ({_short(out_m, 120)})")

        daemon = DaemonProcess(
            "blood_t31",
            blood_wrathd,
            cfg_path,
            http_port,
            b_dir / "wrathd.log",
            env,
            extra_args=["--ui-dir", str(ui_dir.resolve())],
        )
        try:
            daemon.start()
            ok, msg = daemon.wait_ready(timeout=startup_timeout)
            if not ok:
                errors.append(f"blood_t31 start failed: {_short(msg, 220)}")
            else:
                base = daemon.base_url
                _wait_for_paths(base, {HUE_PATH_LAMP}, timeout=10.0)
                _, devs, _ = fetch_devices(base)
                lamp_id = _device_id(find_device(devs, HUE_PATH_LAMP))
                data["lamp_id"] = lamp_id

                if agent_tok:
                    # Confirm agent token authenticates as role="agent" so 403s aren't broken auth.
                    st_ag, _h, raw_ag, js_ag = http_request("GET", f"{base}/v1/grants", token=agent_tok)
                    data["agent_grants_status"] = st_ag
                    if st_ag != 200 or not isinstance(js_ag, dict) or js_ag.get("role") != "agent":
                        errors.append(
                            f"agent GET /v1/grants expected 200 role=agent, got {st_ag} ({_short(raw_ag.decode('utf-8', 'replace'), 120)})"
                        )

                    # 2a. Agent token denied (403) on privileged & critical endpoints.
                    denied_checks: list[tuple[str, str, str, Any]] = [
                        ("homekit_pairing", "GET", "/v1/integrations/homekit/pairing", None),
                        ("admin_error_logs", "GET", "/v1/admin/error-logs", None),
                        ("create_room", "POST", "/v1/rooms", {"name": "T31 Forbidden Room"}),
                        (
                            "create_routine",
                            "POST",
                            "/v1/routines",
                            {"id": "t31-forbidden-routine", "name": "Forbidden", "enabled": False},
                        ),
                        ("list_approvals", "GET", "/v1/approvals", None),
                        (
                            "cover_request",
                            "POST",
                            "/v1/requests",
                            {
                                "path": HUE_PATH_LAMP,
                                "schema": "cover@1",
                                "payload": {"action": "open"},
                                "deadline_ms": 5000,
                            },
                        ),
                    ]
                    denied_statuses: dict[str, int] = {}
                    for chk_name, method, path, body in denied_checks:
                        st, _h, raw, _js = http_request(method, base + path, token=agent_tok, body=body)
                        denied_statuses[chk_name] = st
                        if st != 403:
                            errors.append(
                                f"agent {method} {path} expected 403, got {st} ({_short(raw.decode('utf-8', 'replace'), 120)})"
                            )
                    data["agent_denied_statuses"] = denied_statuses

                    # 2b. x-wrath-agent-session: required rejects root bearer token (403), accepts agent (200).
                    st_as_root, _h, raw_as_root, _js = http_request(
                        "GET",
                        f"{base}/v1/devices",
                        token=ROOT_TOKEN,
                        headers={"x-wrath-agent-session": "required"},
                    )
                    data["agent_session_root_status"] = st_as_root
                    if st_as_root != 403:
                        errors.append(
                            f"root GET /v1/devices with x-wrath-agent-session: required expected 403, got {st_as_root} "
                            f"({_short(raw_as_root.decode('utf-8', 'replace'), 120)})"
                        )
                    st_as_agent, _h, raw_as_agent, _js = http_request(
                        "GET",
                        f"{base}/v1/grants",
                        token=agent_tok,
                        headers={"x-wrath-agent-session": "required"},
                    )
                    data["agent_session_agent_status"] = st_as_agent
                    if st_as_agent != 200:
                        errors.append(
                            f"agent GET /v1/grants with x-wrath-agent-session: required expected 200, got {st_as_agent} "
                            f"({_short(raw_as_agent.decode('utf-8', 'replace'), 120)})"
                        )

                    # 2c. PUT /v1/devices/{id}/protected-load: 403 for agent, 200/204 for root.
                    if not lamp_id:
                        errors.append("missing Hue lamp device id for protected-load check")
                    else:
                        st_pa, _h, raw_pa, _js = http_request(
                            "PUT",
                            f"{base}/v1/devices/{lamp_id}/protected-load",
                            token=agent_tok,
                            body={"protected": True},
                        )
                        data["protected_load_agent_status"] = st_pa
                        if st_pa != 403:
                            errors.append(
                                f"agent PUT protected-load expected 403, got {st_pa} ({_short(raw_pa.decode('utf-8', 'replace'), 120)})"
                            )
                        st_pr_on, _h, raw_pr_on, _js = http_request(
                            "PUT",
                            f"{base}/v1/devices/{lamp_id}/protected-load",
                            token=ROOT_TOKEN,
                            body={"protected": True},
                        )
                        st_pr_off, _h, raw_pr_off, _js = http_request(
                            "PUT",
                            f"{base}/v1/devices/{lamp_id}/protected-load",
                            token=ROOT_TOKEN,
                            body={"protected": False},
                        )
                        data["protected_load_root_on_status"] = st_pr_on
                        data["protected_load_root_off_status"] = st_pr_off
                        if st_pr_on not in (200, 204):
                            errors.append(
                                f"root PUT protected-load=true expected 200/204, got {st_pr_on} ({_short(raw_pr_on.decode('utf-8', 'replace'), 120)})"
                            )
                        if st_pr_off not in (200, 204):
                            errors.append(
                                f"root PUT protected-load=false expected 200/204, got {st_pr_off} ({_short(raw_pr_off.decode('utf-8', 'replace'), 120)})"
                            )

                # 2d. ETag + If-None-Match -> 304 Not Modified on static UI asset.
                st_ui1, hdrs_ui1, raw_ui1, _js = http_request("GET", f"{base}/index.html", token=None)
                etag = hdrs_ui1.get("etag", "")
                data["ui_get_status"] = st_ui1
                data["ui_etag"] = etag
                if st_ui1 != 200 or not etag or raw_ui1 != index_bytes:
                    errors.append(
                        f"GET /index.html expected 200 with ETag and body, got status={st_ui1} etag={etag!r} len={len(raw_ui1)}"
                    )
                else:
                    st_ui2, hdrs_ui2, raw_ui2, _js = http_request(
                        "GET",
                        f"{base}/index.html",
                        token=None,
                        headers={"If-None-Match": etag},
                    )
                    data["ui_304_status"] = st_ui2
                    if st_ui2 != 304 or len(raw_ui2) != 0:
                        errors.append(
                            f"GET /index.html with matching If-None-Match expected 304 empty body, got status={st_ui2} len={len(raw_ui2)}"
                        )
                    elif not hdrs_ui2.get("etag"):
                        errors.append("304 Not Modified response missing ETag header")

                    st_ui3, _hdrs_ui3, raw_ui3, _js = http_request(
                        "GET",
                        f"{base}/index.html",
                        token=None,
                        headers={"If-None-Match": '"t31-nonmatching-etag"'},
                    )
                    data["ui_mismatch_status"] = st_ui3
                    if st_ui3 != 200 or raw_ui3 != index_bytes:
                        errors.append(
                            f"GET /index.html with mismatched If-None-Match expected 200, got status={st_ui3} len={len(raw_ui3)}"
                        )

                # 2e. Slowloris: 10 idle/partial TCP sockets must not stall GET /v1/health (>= 1.0s).
                idle_socks: list[socket.socket] = []
                try:
                    for idx in range(10):
                        s = socket.create_connection(("127.0.0.1", http_port), timeout=2.0)
                        if idx < 5:
                            s.sendall(b"GET /v1/he")
                        idle_socks.append(s)
                    t0 = time.monotonic()
                    st_hl, _h, raw_hl, _js = http_request("GET", f"{base}/v1/health", token=None, timeout=3.0)
                    elapsed = time.monotonic() - t0
                    data["slowloris_health_status"] = st_hl
                    data["slowloris_health_secs"] = round(elapsed, 4)
                    if st_hl != 200:
                        errors.append(f"slowloris GET /v1/health status={st_hl} ({_short(raw_hl.decode('utf-8', 'replace'), 100)})")
                    elif elapsed >= 1.0:
                        errors.append(f"slowloris GET /v1/health stalled for {elapsed:.3f}s (expected < 1.0s)")
                finally:
                    for s in idle_socks:
                        try:
                            s.close()
                        except OSError:
                            pass
        finally:
            daemon.stop()

        blood_ok = not errors
        blood_detail = (
            f"agent 6/6=403, agent-session=403/200, vault seal+list+no-overwrite ok, "
            f"etag=304, slowloris={data.get('slowloris_health_secs')}s, prot-load=403/{data.get('protected_load_root_on_status')}"
            if blood_ok
            else "; ".join(errors[:2])
        )
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=blood_ok,
            diff_ok=blood_ok,
            rust_detail=rust_note,
            blood_detail=blood_detail,
            diff_detail="ok (blood-only + rust vault list)" if blood_ok else "; ".join(errors[:2]),
            blood_errors=errors,
            blood_data=data,
            rust_skipped=True,
        )
    except Exception as exc:
        if daemon is not None:
            daemon.stop()
        return TestOutcome(
            test=test_name,
            rust_ok=True,
            blood_ok=False,
            diff_ok=False,
            rust_detail=rust_note,
            blood_detail=f"exception: {exc}",
            diff_detail=f"exception: {exc}",
            blood_errors=[str(exc)],
            blood_data=data,
            rust_skipped=True,
        )

def compare_sides(name: str, r: SideResult, b: SideResult) -> tuple[bool, str]:
    """Compare normalized Rust vs Blood outputs for one test."""
    diffs: list[str] = []

    if name == "T01_auth_and_public":
        rs = r.data.get("statuses", {})
        bs = b.data.get("statuses", {})
        for k in sorted(set(rs) | set(bs)):
            if rs.get(k) != bs.get(k):
                diffs.append(f"{k}: rust={rs.get(k)} blood={bs.get(k)}")

    elif name == "T02_hub_and_integrations":
        if r.data.get("hub") != b.data.get("hub"):
            diffs.append(f"hub: rust={r.data.get('hub')} blood={b.data.get('hub')}")
        ri = r.data.get("integrations", {})
        bi = b.data.get("integrations", {})
        for k in sorted(set(ri) | set(bi)):
            if ri.get(k) != bi.get(k):
                diffs.append(f"integration {k}: rust={ri.get(k)} blood={bi.get(k)}")

    elif name == "T03_devices_and_rooms_parity":
        rd = r.data.get("devices", {})
        bd = b.data.get("devices", {})
        r_only = sorted(set(rd) - set(bd))
        b_only = sorted(set(bd) - set(rd))
        if r_only:
            diffs.append(f"missing in blood: {r_only[:4]}")
        if b_only:
            diffs.append(f"extra in blood: {b_only[:4]}")
        for p in sorted(set(rd) & set(bd)):
            r_dev = rd[p]
            b_dev = bd[p]
            for fld in ("name", "room", "kind", "available", "summary"):
                if r_dev.get(fld) != b_dev.get(fld):
                    if p == "/astronomy/sun" and fld in ("available", "summary"):
                        r_uninit = r_dev.get("available") is False or r_dev.get("summary") in (None, "", "No data")
                        b_sum = b_dev.get("summary")
                        b_sun_ok = (
                            b_dev.get("available") is True
                            and isinstance(b_sum, str)
                            and b_sum.startswith(("Below the horizon", "Above the horizon"))
                        )
                        if r_uninit and b_sun_ok:
                            continue
                    diffs.append(f"{p}.{fld}: rust={r_dev.get(fld)!r} blood={b_dev.get(fld)!r}")
        rr = r.data.get("rooms", {})
        br = b.data.get("rooms", {})
        if rr != br:
            diffs.append(f"rooms: rust={rr} blood={br}")

    elif name == "T04_paths_and_schemas":
        rp = set(r.data.get("user_paths", [p for p in r.data.get("paths", []) if not _is_internal_path(p)]))
        bp = set(b.data.get("user_paths", [p for p in b.data.get("paths", []) if not _is_internal_path(p)]))
        if rp != bp:
            diffs.append(
                f"non-internal paths: -{len(rp - bp)} +{len(bp - rp)} "
                f"(e.g. rust_only={sorted(rp - bp)[:3]} blood_only={sorted(bp - rp)[:3]})"
            )
        rs = set(r.data.get("schemas", []))
        bs = set(b.data.get("schemas", []))
        missing_r = [s for s in CORE_SCHEMAS if s not in rs]
        missing_b = [s for s in CORE_SCHEMAS if s not in bs]
        if missing_r or missing_b:
            parts: list[str] = []
            if missing_r:
                parts.append(f"rust missing={missing_r}")
            if missing_b:
                parts.append(f"blood missing={missing_b}")
            diffs.append("core schemas: " + ", ".join(parts))

    elif name == "T05_sse_retained_and_live":
        for fld in ("connected", "has_home_layout", "live_received"):
            if r.data.get(fld) != b.data.get(fld):
                diffs.append(f"{fld}: rust={r.data.get(fld)} blood={b.data.get(fld)}")

    elif name == "T06_actuate_hue_light_and_room":
        if r.data.get("checks") != b.data.get("checks"):
            diffs.append(f"hue_checks: rust={r.data.get('checks')} blood={b.data.get('checks')}")
        rw = r.data.get("writes", [])
        bw = b.data.get("writes", [])
        if rw != bw:
            if len(rw) != len(bw):
                diffs.append(f"hue_writes count: rust={len(rw)} blood={len(bw)}")
            else:
                for idx, (a, c) in enumerate(zip(rw, bw)):
                    if a != c:
                        diffs.append(f"hue_write[{idx}]: rust={_short(a, 80)} blood={_short(c, 80)}")
                        break

    elif name == "T07_actuate_lutron_switch_and_dimmer":
        if r.data.get("writes") != b.data.get("writes"):
            diffs.append(f"leap_writes: rust={r.data.get('writes')} blood={b.data.get('writes')}")
        if r.data.get("zone_levels") != b.data.get("zone_levels"):
            diffs.append(f"zone_levels: rust={r.data.get('zone_levels')} blood={b.data.get('zone_levels')}")

    elif name == "T08_crud_rooms_and_rename":
        for fld in ("verified_name", "verified_room", "remaining_rooms"):
            if r.data.get(fld) != b.data.get(fld):
                diffs.append(f"{fld}: rust={r.data.get(fld)!r} blood={b.data.get(fld)!r}")

    elif name == "T09_homekit_pairing_endpoint":
        for fld in ("setup_code", "paired", "locked"):
            if r.data.get(fld) != b.data.get(fld):
                diffs.append(f"{fld}: rust={r.data.get(fld)!r} blood={b.data.get(fld)!r}")
        if r.data.get("setup_uri") != b.data.get("setup_uri"):
            diffs.append(f"setup_uri: rust={r.data.get('setup_uri')!r} blood={b.data.get('setup_uri')!r}")

    elif name == "T11_cli_and_mcp":
        for fld in ("cli_devices_rc", "cli_json_devices_rc", "cli_json_valid", "cli_integrations_rc", "mcp_no_token_rc", "mcp_init_ok", "mcp_list_ok"):
            if r.data.get(fld) != b.data.get(fld):
                diffs.append(f"{fld}: rust={r.data.get(fld)} blood={b.data.get(fld)}")
        if r.data.get("mcp_tool_names") != b.data.get("mcp_tool_names"):
            diffs.append(f"mcp_tools: rust={r.data.get('mcp_tool_names')} blood={b.data.get('mcp_tool_names')}")

    elif name == "T12_flow_toggle_and_hold":
        for fld in ("before_on", "after_on", "approvals_status", "approvals_missing_change"):
            if r.data.get(fld) != b.data.get(fld):
                diffs.append(f"{fld}: rust={r.data.get(fld)} blood={b.data.get(fld)}")
        for ep in ("routines_status", "scenes_status"):
            if r.data.get(ep) == 200 and b.data.get(ep) != 200:
                diffs.append(f"{ep}: rust=200 blood={b.data.get(ep)}")

    elif name == "T20_request_errors_preview_and_undo":
        for fld in ("unknown_path_status", "unknown_path_code", "preview_ok", "unknown_undo_status", "unknown_undo_code"):
            if r.data.get(fld) != b.data.get(fld):
                diffs.append(f"{fld}: rust={r.data.get(fld)!r} blood={b.data.get(fld)!r}")

    elif name == "T23_flow_ui_mgmt_schemas":
        rc = r.data.get("calls", {})
        bc = b.data.get("calls", {})
        for k in sorted(set(rc) | set(bc)):
            if rc.get(k) != bc.get(k):
                diffs.append(f"{k}: rust={rc.get(k)} blood={bc.get(k)}")

    elif name == "T25_traits_and_snapshot_jpeg":
        for fld in ("snapshot_lamp_status", "snapshot_missing_status"):
            if r.data.get(fld) != b.data.get(fld):
                diffs.append(f"{fld}: rust={r.data.get(fld)} blood={b.data.get(fld)}")
        r_set = set(r.data.get("w17_schemas_present", []))
        b_set = set(b.data.get("w17_schemas_present", []))
        missing_in_blood = sorted(r_set - b_set)
        if missing_in_blood:
            diffs.append(f"w17 schemas missing in blood vs rust: {missing_in_blood}")

    if not diffs:
        return True, "match"
    return False, "; ".join(diffs[:3])


def _start_hue_server(certs: TestCerts, requested_port: int | None) -> MockHueServer:
    if requested_port is not None:
        srv = MockHueServer(certs.hue_leaf_cert, certs.hue_leaf_key, port=requested_port).start()
        print(f"[mocks] Hue HTTPS listening on {srv.base_url} (requested port={requested_port})")
        return srv
    # Auto: try 443 first (Blood's hue adapter currently uses port 443 when unpatched), else ephemeral.
    try:
        srv = MockHueServer(certs.hue_leaf_cert, certs.hue_leaf_key, port=443).start()
        print(f"[mocks] Hue HTTPS listening on {srv.base_url} (bound default 443; pass --hue-port 0 for ephemeral)")
        return srv
    except OSError as exc:
        srv = MockHueServer(certs.hue_leaf_cert, certs.hue_leaf_key, port=0).start()
        print(f"[mocks] Hue HTTPS listening on {srv.base_url} (ephemeral; port 443 unavailable: {exc})")
        return srv


def _verify_binaries(directory: Path, label: str) -> None:
    for name in ("wrathd", "wrath", "wrath-mcp"):
        p = directory / name
        if not p.is_file():
            raise FileNotFoundError(f"missing {label} binary: {p}")


def print_summary(outcomes: list[TestOutcome]) -> None:
    print("")
    header = f"{'Test':<42} | {'Rust':<4} | {'Blood':<5} | {'Diff':<4} | Notes"
    print(header)
    print("-" * len(header))
    for o in outcomes:
        rs = "SKIP" if o.rust_skipped else ("PASS" if o.rust_ok else "FAIL")
        bs = "PASS" if o.blood_ok else "FAIL"
        ds = ("N/A" if o.diff_ok else "FAIL") if o.rust_skipped else ("PASS" if o.diff_ok else "FAIL")
        notes: list[str] = []
        if not o.rust_ok:
            notes.append(f"R:{o.rust_detail}")
        if not o.blood_ok:
            notes.append(f"B:{o.blood_detail}")
        if not o.diff_ok and o.diff_detail not in ("match", "ok"):
            notes.append(f"D:{o.diff_detail}")
        note_str = " | ".join(notes) if notes else (o.blood_detail if o.rust_skipped else o.rust_detail)
        print(f"{o.test:<42} | {rs:<4} | {bs:<5} | {ds:<4} | {_short(note_str, 110)}")
    passed = sum(1 for o in outcomes if o.rust_ok and o.blood_ok and o.diff_ok)
    print(f"\nSummary: {passed}/{len(outcomes)} parity checks passed.")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Rust-vs-Blood differential E2E parity harness for Wrath.")
    parser.add_argument("--rust-dir", required=True, help="Directory containing Rust wrathd, wrath, wrath-mcp binaries.")
    parser.add_argument("--blood-dir", required=True, help="Directory containing Blood wrathd, wrath, wrath-mcp binaries.")
    parser.add_argument("--keep-tmp", action="store_true", help="Keep temporary work directory and daemon logs on exit.")
    parser.add_argument("--report", default=None, help="Optional path to write JSON parity report.")
    parser.add_argument("--hue-port", type=int, default=None, help="Mock Hue HTTPS port (default: try 443, else ephemeral 0).")
    parser.add_argument("--lutron-port", type=int, default=DEFAULT_LUTRON_PORT, help="Mock Lutron LEAP mTLS port (default: 8081).")
    parser.add_argument("--startup-timeout", type=float, default=20.0, help="Seconds to wait for daemon /v1/health.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rust_dir = Path(args.rust_dir).resolve()
    blood_dir = Path(args.blood_dir).resolve()

    _verify_binaries(rust_dir, "rust")
    _verify_binaries(blood_dir, "blood")

    tmp_root = Path(tempfile.mkdtemp(prefix="wrath-e2e-parity-"))
    print(f"[harness] workdir={tmp_root}")
    hue: MockHueServer | None = None
    lutron: MockLutronServer | None = None

    try:
        certs = generate_test_certs(tmp_root / "certs")
        sun = MockSun()
        hue = _start_hue_server(certs, args.hue_port)
        try:
            lutron = MockLutronServer(certs.lutron_ca_cert, certs.lutron_ca_key, port=args.lutron_port).start()
        except OSError as exc:
            print(f"[error] failed to bind MockLutronServer on 127.0.0.1:{args.lutron_port}: {exc}", file=sys.stderr)
            return 1
        print(f"[mocks] Lutron LEAP mTLS listening on 127.0.0.1:{lutron.port}")

        rust_wrathd = rust_dir / "wrathd"
        blood_wrathd = blood_dir / "wrathd"

        seed_vault, seed_state_db, agent_token = seed_vault_and_agent(rust_wrathd, tmp_root / "seed", sun)
        print("[harness] seeded vault.bin v2 + agent token via Rust wrathd")

        def run_daemon_pass(label: str, bin_dir: Path) -> dict[str, SideResult]:
            assert hue is not None and lutron is not None
            hue.reset(drop_sse=True)
            lutron.reset(drop_clients=True)
            time.sleep(0.1)

            side_dir = tmp_root / label
            data_dir = side_dir / "data"
            cfg_path = side_dir / "wrath.toml"
            http_port = pick_free_port()
            hk_port = pick_free_port()
            write_wrath_config(
                cfg_path=cfg_path,
                data_dir=data_dir,
                http_port=http_port,
                hk_port=hk_port,
                sun=sun,
                include_bridges=True,
                hue_base_url=hue.base_url,
                certs=certs,
            )
            write_rooms_toml(data_dir)
            write_hue_paths(data_dir)
            copy_if_exists(seed_vault, data_dir / "vault.bin", mode=0o600)
            copy_if_exists(seed_state_db, data_dir / "state.db", mode=0o600)

            env = base_env(side_dir)
            daemon = DaemonProcess(label, bin_dir / "wrathd", cfg_path, http_port, side_dir / "wrathd.log", env)
            try:
                daemon.start()
                ok, msg = daemon.wait_ready(timeout=args.startup_timeout)
                if not ok:
                    print(f"[{label}] failed to start: {_short(msg, 300)}")
                    return {
                        t: SideResult(ok=False, detail=f"daemon start failed: {_short(msg, 120)}", errors=[msg])
                        for t in (
                            "T01_auth_and_public",
                            "T02_hub_and_integrations",
                            "T03_devices_and_rooms_parity",
                            "T04_paths_and_schemas",
                            "T05_sse_retained_and_live",
                            "T06_actuate_hue_light_and_room",
                            "T07_actuate_lutron_switch_and_dimmer",
                            "T08_crud_rooms_and_rename",
                            "T09_homekit_pairing_endpoint",
                            "T11_cli_and_mcp",
                            "T12_flow_toggle_and_hold",
                            "T20_request_errors_preview_and_undo",
                            "T23_flow_ui_mgmt_schemas",
                            "T25_traits_and_snapshot_jpeg",
                        )
                    }
                print(f"[{label}] ready on {daemon.base_url}; waiting for discovery...")
                daemon.wait_discovery(min_devices=5, timeout=10.0)
                return _run_suite_for_side(label, bin_dir, daemon, cfg_path, side_dir, env, agent_token, hue, lutron)
            finally:
                daemon.stop()

        rust_results = run_daemon_pass("rust", rust_dir)
        blood_results = run_daemon_pass("blood", blood_dir)

        standalone: dict[str, TestOutcome] = {}
        standalone["T10_vault_roundtrip_rust_blood_rust"] = run_t10_vault_roundtrip(
            tmp_root, rust_wrathd, blood_wrathd, sun, args.startup_timeout
        )
        standalone["T13_insteon_plm_actuate_and_poll"] = run_t13_insteon_plm_actuate_and_poll(
            tmp_root, blood_wrathd, sun, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T14_persistence_across_restart"] = run_t14_persistence_across_restart(
            tmp_root,
            rust_wrathd,
            blood_wrathd,
            sun,
            hue,
            lutron,
            certs,
            seed_vault,
            seed_state_db,
            args.startup_timeout,
        )
        standalone["T15_vault_write_roundtrip_strict"] = run_t15_vault_write_roundtrip_strict(
            tmp_root, rust_wrathd, blood_wrathd, sun, hue, lutron, certs, args.startup_timeout
        )
        standalone["T16_shadow_mode_blocks_writes"] = run_t16_shadow_mode_blocks_writes(
            tmp_root, blood_wrathd, sun, hue, lutron, certs, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T17_flow_hold_and_scene_activate"] = run_t17_flow_hold_and_scene_activate(
            tmp_root, blood_wrathd, sun, hue, lutron, certs, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T18_shadow_oauth_and_error_dedup"] = run_t18_shadow_oauth_and_error_dedup(
            tmp_root, rust_wrathd, blood_wrathd, sun, certs, seed_state_db, args.startup_timeout
        )
        standalone["T19_adaptive_lighting_actuation_and_count"] = run_t19_adaptive_lighting_actuation_and_count(
            tmp_root, rust_wrathd, blood_wrathd, sun, hue, certs, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T21_approvals_lifecycle"] = run_t21_approvals_lifecycle(
            tmp_root, blood_wrathd, sun, hue, certs, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T22_integration_admin_and_pairing_routes"] = run_t22_integration_admin_and_pairing_routes(
            tmp_root, rust_wrathd, blood_wrathd, sun, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T24_sse_filtering_and_status"] = run_t24_sse_filtering_and_status(
            tmp_root, rust_wrathd, blood_wrathd, sun, hue, certs, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T26_wrathbk1_backup_roundtrip"] = run_t26_wrathbk1_backup_roundtrip(
            tmp_root, rust_wrathd, blood_wrathd, sun, seed_vault, seed_state_db
        )
        standalone["T27_js_plugin_runtime"] = run_t27_js_plugin_runtime(
            tmp_root, blood_wrathd, sun, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T28_cover_schema_and_agent_grants"] = run_t28_cover_schema_and_agent_grants(
            tmp_root, blood_wrathd, sun, hue, certs, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T29_rust_mcp_against_blood"] = run_t29_rust_mcp_against_blood(
            tmp_root, rust_dir / "wrath-mcp", blood_wrathd, sun, hue, certs, seed_vault, seed_state_db, args.startup_timeout
        )
        standalone["T30_true_dropin_rust_to_blood_to_rust"] = run_t30_true_dropin_rust_to_blood_to_rust(
            tmp_root, rust_wrathd, blood_wrathd, sun, hue, lutron, certs, args.startup_timeout
        )
        standalone["T31_security_and_cutover_gates"] = run_t31_security_and_cutover_gates(
            tmp_root, rust_wrathd, blood_wrathd, sun, hue, certs, seed_vault, args.startup_timeout
        )

        order = [
            "T01_auth_and_public",
            "T02_hub_and_integrations",
            "T03_devices_and_rooms_parity",
            "T04_paths_and_schemas",
            "T05_sse_retained_and_live",
            "T06_actuate_hue_light_and_room",
            "T07_actuate_lutron_switch_and_dimmer",
            "T08_crud_rooms_and_rename",
            "T09_homekit_pairing_endpoint",
            "T10_vault_roundtrip_rust_blood_rust",
            "T11_cli_and_mcp",
            "T12_flow_toggle_and_hold",
            "T13_insteon_plm_actuate_and_poll",
            "T14_persistence_across_restart",
            "T15_vault_write_roundtrip_strict",
            "T16_shadow_mode_blocks_writes",
            "T17_flow_hold_and_scene_activate",
            "T18_shadow_oauth_and_error_dedup",
            "T19_adaptive_lighting_actuation_and_count",
            "T20_request_errors_preview_and_undo",
            "T21_approvals_lifecycle",
            "T22_integration_admin_and_pairing_routes",
            "T23_flow_ui_mgmt_schemas",
            "T24_sse_filtering_and_status",
            "T25_traits_and_snapshot_jpeg",
            "T26_wrathbk1_backup_roundtrip",
            "T27_js_plugin_runtime",
            "T28_cover_schema_and_agent_grants",
            "T29_rust_mcp_against_blood",
            "T30_true_dropin_rust_to_blood_to_rust",
            "T31_security_and_cutover_gates",
        ]

        outcomes: list[TestOutcome] = []
        for name in order:
            if name in standalone:
                outcomes.append(standalone[name])
                continue
            r_res = rust_results.get(name, SideResult(ok=False, detail="missing result"))
            b_res = blood_results.get(name, SideResult(ok=False, detail="missing result"))
            diff_ok, diff_detail = compare_sides(name, r_res, b_res)
            outcomes.append(
                TestOutcome(
                    test=name,
                    rust_ok=r_res.ok,
                    blood_ok=b_res.ok,
                    diff_ok=diff_ok,
                    rust_detail=r_res.detail,
                    blood_detail=b_res.detail,
                    diff_detail=diff_detail,
                    rust_errors=r_res.errors,
                    blood_errors=b_res.errors,
                    rust_data=r_res.data,
                    blood_data=b_res.data,
                )
            )

        print_summary(outcomes)

        if args.report:
            report_path = Path(args.report)
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_payload = {
                "rust_dir": str(rust_dir),
                "blood_dir": str(blood_dir),
                "hue_base_url": hue.base_url,
                "lutron_port": lutron.port,
                "workdir": str(tmp_root),
                "passed": sum(1 for o in outcomes if o.rust_ok and o.blood_ok and o.diff_ok),
                "total": len(outcomes),
                "outcomes": [asdict(o) for o in outcomes],
            }
            report_path.write_text(json.dumps(report_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"[harness] wrote JSON report to {report_path}")

        all_ok = all(o.rust_ok and o.blood_ok and o.diff_ok for o in outcomes)
        return 0 if all_ok else 1
    finally:
        if lutron is not None:
            lutron.stop()
        if hue is not None:
            hue.stop()
        if args.keep_tmp:
            print(f"[harness] kept temporary directory: {tmp_root}")
        else:
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())