"""Ephemeral, zero-dependency mock servers and TLS fixtures for Wrath E2E parity."""

from __future__ import annotations

import copy
import datetime as dt
import http.server
import json
import os
import queue
import select
import socket
import ssl

try:
    import pty as _pty
    import termios as _termios
except ImportError:  # pragma: no cover - non-POSIX platforms
    _pty = None
    _termios = None
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

HUE_APP_KEY = "parity-hue-application-key-0123456789"
HUE_BRIDGE_CN = "001788fffe123456"

HUE_DEV_LAMP_ID = "11111111-1111-4111-8111-111111111101"
HUE_DEV_HALL_ID = "11111111-1111-4111-8111-111111111102"
HUE_LIGHT_LAMP_ID = "22222222-2222-4222-8222-222222222201"
HUE_LIGHT_HALL_ID = "22222222-2222-4222-8222-222222222202"
HUE_ROOM_LIVING_ID = "33333333-3333-4333-8333-333333333301"
HUE_GROUPED_LIGHT_ID = "44444444-4444-4444-8444-444444444401"
HUE_ZB_LAMP_ID = "55555555-5555-4555-8555-555555555501"
HUE_ZB_HALL_ID = "55555555-5555-4555-8555-555555555502"
HUE_DEV_TEMP_ID = "11111111-1111-4111-8111-111111111199"
HUE_LIGHT_TEMP_ID = "22222222-2222-4222-8222-222222222299"
HUE_ZB_TEMP_ID = "55555555-5555-4555-8555-555555555599"

HUE_PATH_ROOM_LIVING = "/hue/rooms/living-room"
HUE_PATH_LAMP = "/hue/rooms/living-room/desk-lamp"
HUE_PATH_HALL = "/hue/rooms/living-room/hall-bulb"

HUE_PATHS_MAP: dict[str, str] = {
    "room/" + HUE_ROOM_LIVING_ID: HUE_PATH_ROOM_LIVING,
    "light/" + HUE_LIGHT_LAMP_ID: HUE_PATH_LAMP,
    "light/" + HUE_LIGHT_HALL_ID: HUE_PATH_HALL,
}

LUTRON_SERVER_NAME = "SmartBridgeTEST01"
DEFAULT_LUTRON_PORT = 8081

LUTRON_PATH_SINK = "/lutron/kitchen/sink_light"
LUTRON_PATH_CABINET = "/lutron/kitchen/under_cabinet"
LUTRON_PATH_GARAGE_OCC = "/lutron/garage/garage_occupancy"
LUTRON_PATH_KITCHEN_OCC = "/lutron/kitchen/kitchen_occupancy"

INSTEON_PLM_ADDR = b"\x01\x02\x03"
INSTEON_PLM_ADDR_STR = "01.02.03"
INSTEON_DIMMER_ADDR = b"\x30\xa3\xbe"
INSTEON_DIMMER_ADDR_STR = "30.a3.be"
INSTEON_DIMMER_PATH = "/insteon/kitchen/sink"

WriteRecord = tuple[str, str, dict[str, str], Any]
HttpRequestRecord = tuple[str, str, dict[str, str], bytes]


def pick_free_port(host: str = "127.0.0.1") -> int:
    """Return an available ephemeral TCP port on host."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _utc_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_openssl(args: list[str], cwd: Path) -> None:
    proc = subprocess.run(
        ["openssl"] + args,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        cmd = "openssl " + " ".join(args)
        msg = (
            f"command failed ({proc.returncode}): {cmd}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
        raise RuntimeError(msg)


def _write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def _gen_rsa_key(path: Path, cwd: Path) -> None:
    _run_openssl(
        ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(path)],
        cwd=cwd,
    )
    os.chmod(path, 0o600)


@dataclass(frozen=True)
class TestCerts:
    """Paths to generated PEM certificates and private keys."""

    hue_ca_cert: str
    hue_ca_key: str
    hue_leaf_cert: str
    hue_leaf_key: str
    lutron_ca_cert: str
    lutron_ca_key: str
    lutron_client_cert: str
    lutron_client_key: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def generate_test_certs(cert_dir: str | Path) -> TestCerts:
    """Generate Hue CA + pinned leaf cert and Lutron self-signed CA + mTLS client cert/key."""
    root = Path(cert_dir)
    root.mkdir(parents=True, exist_ok=True)

    hue_ca_key = root / "hue-ca.key"
    hue_ca_cert = root / "hue-ca.pem"
    hue_leaf_key = root / "hue-leaf.key"
    hue_leaf_csr = root / "hue-leaf.csr"
    hue_leaf_cert = root / "hue-leaf.pem"

    lutron_ca_key = root / "lutron-ca.key"
    lutron_ca_cert = root / "lutron-ca.pem"
    lutron_client_key = root / "lutron-client.key"
    lutron_client_csr = root / "lutron-client.csr"
    lutron_client_cert = root / "lutron-client.pem"

    hue_ca_cfg = root / "hue-ca.cnf"
    _write_text(
        hue_ca_cfg,
        "\n".join(
            [
                "[req]",
                "distinguished_name = dn",
                "x509_extensions = v3_ca",
                "prompt = no",
                "[dn]",
                "CN = HueTestRootCA",
                "[v3_ca]",
                "basicConstraints = critical, CA:TRUE",
                "keyUsage = critical, keyCertSign, cRLSign",
                "subjectKeyIdentifier = hash",
                "",
            ]
        ),
    )

    hue_leaf_cfg = root / "hue-leaf.cnf"
    _write_text(
        hue_leaf_cfg,
        "\n".join(
            [
                "[req]",
                "distinguished_name = dn",
                "prompt = no",
                "[dn]",
                f"CN = {HUE_BRIDGE_CN}",
                "[v3_leaf]",
                "basicConstraints = critical, CA:FALSE",
                "keyUsage = critical, digitalSignature, keyEncipherment",
                "extendedKeyUsage = serverAuth",
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid,issuer",
                "subjectAltName = @alt_names",
                "[alt_names]",
                "IP.1 = 127.0.0.1",
                f"DNS.1 = {HUE_BRIDGE_CN}",
                "DNS.2 = localhost",
                "",
            ]
        ),
    )

    lutron_ca_cfg = root / "lutron-ca.cnf"
    _write_text(
        lutron_ca_cfg,
        "\n".join(
            [
                "[req]",
                "distinguished_name = dn",
                "x509_extensions = v3_ca",
                "prompt = no",
                "[dn]",
                f"CN = {LUTRON_SERVER_NAME}",
                "[v3_ca]",
                "basicConstraints = critical, CA:TRUE",
                "keyUsage = critical, digitalSignature, keyEncipherment, keyCertSign, cRLSign",
                "subjectKeyIdentifier = hash",
                "subjectAltName = @alt_names",
                "[alt_names]",
                f"DNS.1 = {LUTRON_SERVER_NAME}",
                "DNS.2 = localhost",
                "IP.1 = 127.0.0.1",
                "",
            ]
        ),
    )

    lutron_client_cfg = root / "lutron-client.cnf"
    _write_text(
        lutron_client_cfg,
        "\n".join(
            [
                "[req]",
                "distinguished_name = dn",
                "prompt = no",
                "[dn]",
                "CN = wrath-lutron-client",
                "[v3_client]",
                "basicConstraints = critical, CA:FALSE",
                "keyUsage = critical, digitalSignature, keyEncipherment",
                "extendedKeyUsage = clientAuth",
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid,issuer",
                "",
            ]
        ),
    )

    # 1. Hue CA + leaf (CA:FALSE, CN=001788fffe123456)
    _gen_rsa_key(hue_ca_key, root)
    _run_openssl(
        [
            "req",
            "-x509",
            "-new",
            "-sha256",
            "-days",
            "30",
            "-set_serial",
            "1001",
            "-key",
            str(hue_ca_key),
            "-config",
            str(hue_ca_cfg),
            "-out",
            str(hue_ca_cert),
        ],
        cwd=root,
    )
    _gen_rsa_key(hue_leaf_key, root)
    _run_openssl(
        [
            "req",
            "-new",
            "-sha256",
            "-key",
            str(hue_leaf_key),
            "-config",
            str(hue_leaf_cfg),
            "-out",
            str(hue_leaf_csr),
        ],
        cwd=root,
    )
    _run_openssl(
        [
            "x509",
            "-req",
            "-sha256",
            "-days",
            "30",
            "-set_serial",
            "1002",
            "-in",
            str(hue_leaf_csr),
            "-CA",
            str(hue_ca_cert),
            "-CAkey",
            str(hue_ca_key),
            "-extfile",
            str(hue_leaf_cfg),
            "-extensions",
            "v3_leaf",
            "-out",
            str(hue_leaf_cert),
        ],
        cwd=root,
    )

    # 2. Lutron self-signed CA (CA:TRUE, CN=SmartBridgeTEST01) + client cert/key for mTLS
    _gen_rsa_key(lutron_ca_key, root)
    _run_openssl(
        [
            "req",
            "-x509",
            "-new",
            "-sha256",
            "-days",
            "30",
            "-set_serial",
            "2001",
            "-key",
            str(lutron_ca_key),
            "-config",
            str(lutron_ca_cfg),
            "-out",
            str(lutron_ca_cert),
        ],
        cwd=root,
    )
    _gen_rsa_key(lutron_client_key, root)
    _run_openssl(
        [
            "req",
            "-new",
            "-sha256",
            "-key",
            str(lutron_client_key),
            "-config",
            str(lutron_client_cfg),
            "-out",
            str(lutron_client_csr),
        ],
        cwd=root,
    )
    _run_openssl(
        [
            "x509",
            "-req",
            "-sha256",
            "-days",
            "30",
            "-set_serial",
            "2002",
            "-in",
            str(lutron_client_csr),
            "-CA",
            str(lutron_ca_cert),
            "-CAkey",
            str(lutron_ca_key),
            "-extfile",
            str(lutron_client_cfg),
            "-extensions",
            "v3_client",
            "-out",
            str(lutron_client_cert),
        ],
        cwd=root,
    )

    for tmp in (hue_leaf_csr, lutron_client_csr, hue_ca_cfg, hue_leaf_cfg, lutron_ca_cfg, lutron_client_cfg):
        try:
            tmp.unlink()
        except OSError:
            pass

    return TestCerts(
        hue_ca_cert=str(hue_ca_cert),
        hue_ca_key=str(hue_ca_key),
        hue_leaf_cert=str(hue_leaf_cert),
        hue_leaf_key=str(hue_leaf_key),
        lutron_ca_cert=str(lutron_ca_cert),
        lutron_ca_key=str(lutron_ca_key),
        lutron_client_cert=str(lutron_client_cert),
        lutron_client_key=str(lutron_client_key),
    )


class _QuietThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Suppress noisy tracebacks on abrupt TLS/SSE disconnects during shutdown.
        pass


class _TlsThreadingHTTPServer(_QuietThreadingHTTPServer):
    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        ssl_context: ssl.SSLContext,
    ) -> None:
        self._ssl_context = ssl_context
        super().__init__(server_address, handler_cls)

    def get_request(self) -> tuple[socket.socket, Any]:
        raw_sock, addr = super().get_request()
        raw_sock.settimeout(5.0)
        try:
            tls_sock = self._ssl_context.wrap_socket(raw_sock, server_side=True)
            tls_sock.settimeout(None)
            return tls_sock, addr
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise


def _initial_hue_state() -> dict[str, list[dict[str, Any]]]:
    return {
        "device": [
            {
                "id": HUE_DEV_LAMP_ID,
                "type": "device",
                "metadata": {"name": "Desk Lamp", "archetype": "table_shade"},
                "product_data": {
                    "model_id": "LTA001",
                    "manufacturer_name": "Signify",
                    "product_name": "Hue ambiance lamp",
                    "certified": True,
                },
                "services": [
                    {"rid": HUE_LIGHT_LAMP_ID, "rtype": "light"},
                    {"rid": HUE_ZB_LAMP_ID, "rtype": "zigbee_connectivity"},
                ],
            },
            {
                "id": HUE_DEV_HALL_ID,
                "type": "device",
                "metadata": {"name": "Hall Bulb", "archetype": "classic_bulb"},
                "product_data": {
                    "model_id": "LWA001",
                    "manufacturer_name": "Signify",
                    "product_name": "Hue white lamp",
                    "certified": True,
                },
                "services": [
                    {"rid": HUE_LIGHT_HALL_ID, "rtype": "light"},
                    {"rid": HUE_ZB_HALL_ID, "rtype": "zigbee_connectivity"},
                ],
            },
        ],
        "light": [
            {
                "id": HUE_LIGHT_LAMP_ID,
                "type": "light",
                "owner": {"rid": HUE_DEV_LAMP_ID, "rtype": "device"},
                "metadata": {"name": "Desk Lamp", "archetype": "table_shade"},
                "on": {"on": True},
                "dimming": {"brightness": 100.0, "min_dim_level": 1.0},
                "color_temperature": {
                    "mirek": 250,
                    "mirek_valid": True,
                    "mirek_schema": {"mirek_minimum": 153, "mirek_maximum": 500},
                },
            },
            {
                "id": HUE_LIGHT_HALL_ID,
                "type": "light",
                "owner": {"rid": HUE_DEV_HALL_ID, "rtype": "device"},
                "metadata": {"name": "Hall Bulb", "archetype": "classic_bulb"},
                "on": {"on": False},
                "dimming": {"brightness": 50.0, "min_dim_level": 1.0},
            },
        ],
        "room": [
            {
                "id": HUE_ROOM_LIVING_ID,
                "type": "room",
                "metadata": {"name": "Living Room", "archetype": "living_room"},
                "children": [
                    {"rid": HUE_DEV_LAMP_ID, "rtype": "device"},
                    {"rid": HUE_DEV_HALL_ID, "rtype": "device"},
                ],
                "services": [
                    {"rid": HUE_GROUPED_LIGHT_ID, "rtype": "grouped_light"},
                ],
            },
        ],
        "grouped_light": [
            {
                "id": HUE_GROUPED_LIGHT_ID,
                "type": "grouped_light",
                "owner": {"rid": HUE_ROOM_LIVING_ID, "rtype": "room"},
                "on": {"on": True},
                "dimming": {"brightness": 100.0},
            },
        ],
        "zigbee_connectivity": [
            {
                "id": HUE_ZB_LAMP_ID,
                "type": "zigbee_connectivity",
                "owner": {"rid": HUE_DEV_LAMP_ID, "rtype": "device"},
                "status": "connected",
                "mac_address": "00:17:88:01:00:00:00:01",
            },
            {
                "id": HUE_ZB_HALL_ID,
                "type": "zigbee_connectivity",
                "owner": {"rid": HUE_DEV_HALL_ID, "rtype": "device"},
                "status": "connectivity_issue",
                "mac_address": "00:17:88:01:00:00:00:02",
            },
        ],
    }


class MockHueServer:
    """HTTPS TLS 1.2+ Philips Hue CLIP v2 mock server with SSE eventstream."""

    def __init__(
        self,
        cert_path: str,
        key_path: str,
        app_key: str = HUE_APP_KEY,
        host: str = "127.0.0.1",
        port: int = 0,
        keepalive_interval: float = 2.0,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.port = 0
        self.cert_path = cert_path
        self.key_path = key_path
        self.app_key = app_key
        self.keepalive_interval = keepalive_interval

        self._lock = threading.Lock()
        self._resources: dict[str, list[dict[str, Any]]] = _initial_hue_state()
        self.recorded_writes: list[WriteRecord] = []
        self._sse_clients: list[queue.Queue[bytes | None]] = []
        self._event_seq = 0
        self._stop_event = threading.Event()
        self._server: _TlsThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        if self.port == 443:
            return f"https://{self.host}"
        return f"https://{self.host}:{self.port}"

    def start(self) -> "MockHueServer":
        if self._server is not None:
            return self
        self._stop_event.clear()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=self.cert_path, keyfile=self.key_path)

        parent = self

        class HueHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, status: int, payload: Any) -> None:
                raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                self.close_connection = True

            def _check_auth(self) -> bool:
                supplied = self.headers.get("hue-application-key")
                if supplied != parent.app_key:
                    self._send_json(403, {"errors": [{"description": "unauthorized user"}], "data": []})
                    return False
                return True

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                if path == "/eventstream/clip/v2":
                    self._handle_sse()
                    return
                if path == "/clip/v2/resource":
                    with parent._lock:
                        all_items: list[dict[str, Any]] = []
                        for items in parent._resources.values():
                            all_items.extend(copy.deepcopy(items))
                    self._send_json(200, {"errors": [], "data": all_items})
                    return
                prefix = "/clip/v2/resource/"
                if path.startswith(prefix):
                    rest = path[len(prefix):].strip("/")
                    parts = rest.split("/") if rest else []
                    if len(parts) == 1:
                        rtype = parts[0]
                        with parent._lock:
                            items = copy.deepcopy(parent._resources.get(rtype, []))
                        self._send_json(200, {"errors": [], "data": items})
                        return
                    if len(parts) == 2:
                        rtype, rid = parts[0], parts[1]
                        with parent._lock:
                            matches = [
                                copy.deepcopy(item)
                                for item in parent._resources.get(rtype, [])
                                if item.get("id") == rid
                            ]
                        if not matches:
                            self._send_json(404, {"errors": [{"description": "not found"}], "data": []})
                            return
                        self._send_json(200, {"errors": [], "data": matches})
                        return
                self._send_json(404, {"errors": [{"description": "not found"}], "data": []})

            def do_PUT(self) -> None:
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except Exception as exc:
                    self._send_json(400, {"errors": [{"description": f"invalid json: {exc}"}], "data": []})
                    return

                headers_dict = {k.lower(): v for k, v in self.headers.items()}
                light_prefix = "/clip/v2/resource/light/"
                gl_prefix = "/clip/v2/resource/grouped_light/"
                if path.startswith(light_prefix):
                    rtype = "light"
                    rid = path[len(light_prefix):].strip("/")
                elif path.startswith(gl_prefix):
                    rtype = "grouped_light"
                    rid = path[len(gl_prefix):].strip("/")
                else:
                    self._send_json(404, {"errors": [{"description": "unsupported PUT target"}], "data": []})
                    return

                updated_events = parent._apply_put(rtype, rid, path, headers_dict, body)
                if updated_events is None:
                    self._send_json(404, {"errors": [{"description": "resource not found"}], "data": []})
                    return
                self._send_json(200, {"data": [{"rid": rid, "rtype": rtype}], "errors": []})
                if updated_events:
                    parent.push_sse_update(updated_events)

            def _handle_sse(self) -> None:
                q: queue.Queue[bytes | None] = queue.Queue()
                with parent._lock:
                    parent._sse_clients.append(q)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    self.wfile.write(b": hi\n\n")
                    self.wfile.flush()
                    while not parent._stop_event.is_set():
                        try:
                            chunk = q.get(timeout=parent.keepalive_interval)
                        except queue.Empty:
                            chunk = b": keepalive\n\n"
                        if chunk is None:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                    pass
                finally:
                    with parent._lock:
                        if q in parent._sse_clients:
                            parent._sse_clients.remove(q)
                    self.close_connection = True

        self._server = _TlsThreadingHTTPServer((self.host, self._requested_port), HueHandler, ctx)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return self

    def _apply_put(
        self,
        rtype: str,
        rid: str,
        path: str,
        headers: dict[str, str],
        body: Any,
    ) -> list[dict[str, Any]] | None:
        with self._lock:
            self.recorded_writes.append(("PUT", path, headers, copy.deepcopy(body)))
            items = self._resources.get(rtype, [])
            target = next((item for item in items if item.get("id") == rid), None)
            if target is None or not isinstance(body, dict):
                return None

            delta: dict[str, Any] = {"id": rid, "type": rtype}
            if "owner" in target:
                delta["owner"] = copy.deepcopy(target["owner"])
            self._merge_light_fields(target, delta, body)
            return [delta]

    @staticmethod
    def _merge_light_fields(target: dict[str, Any], delta: dict[str, Any], body: dict[str, Any]) -> None:
        if isinstance(body.get("on"), dict) and "on" in body["on"]:
            val = bool(body["on"]["on"])
            target["on"] = {"on": val}
            delta["on"] = {"on": val}
        if isinstance(body.get("dimming"), dict) and "brightness" in body["dimming"]:
            br = float(body["dimming"]["brightness"])
            br = max(0.0, min(100.0, br))
            dim = dict(target.get("dimming") or {})
            dim["brightness"] = br
            target["dimming"] = dim
            delta["dimming"] = {"brightness": br}
        if isinstance(body.get("color_temperature"), dict) and "mirek" in body["color_temperature"]:
            mirek = int(round(float(body["color_temperature"]["mirek"])))
            ct = dict(target.get("color_temperature") or {})
            ct["mirek"] = mirek
            ct["mirek_valid"] = True
            target["color_temperature"] = ct
            delta["color_temperature"] = {"mirek": mirek, "mirek_valid": True}

    def push_sse_update(self, items: list[dict[str, Any]], event_type: str = "update") -> None:
        with self._lock:
            self._event_seq += 1
            seq = self._event_seq
            envelope = [
                {
                    "creationtime": _utc_iso(),
                    "id": str(uuid.uuid4()),
                    "type": event_type,
                    "data": copy.deepcopy(items),
                }
            ]
            frame = f"id: {seq}\ndata: {json.dumps(envelope, separators=(',', ':'))}\n\n".encode("utf-8")
            clients = list(self._sse_clients)
        for q in clients:
            q.put(frame)

    def add_temp_light(self) -> None:
        """Add a temporary Hue light resource and broadcast an SSE add event."""
        dev_obj: dict[str, Any] = {
            "id": HUE_DEV_TEMP_ID,
            "type": "device",
            "metadata": {"name": "Temp Bulb", "archetype": "classic_bulb"},
            "product_data": {
                "model_id": "LWA001",
                "manufacturer_name": "Signify",
                "product_name": "Hue white lamp",
                "certified": True,
            },
            "services": [
                {"rid": HUE_LIGHT_TEMP_ID, "rtype": "light"},
                {"rid": HUE_ZB_TEMP_ID, "rtype": "zigbee_connectivity"},
            ],
        }
        light_obj: dict[str, Any] = {
            "id": HUE_LIGHT_TEMP_ID,
            "type": "light",
            "owner": {"rid": HUE_DEV_TEMP_ID, "rtype": "device"},
            "metadata": {"name": "Temp Bulb", "archetype": "classic_bulb"},
            "on": {"on": True},
            "dimming": {"brightness": 75.0, "min_dim_level": 1.0},
        }
        zb_obj: dict[str, Any] = {
            "id": HUE_ZB_TEMP_ID,
            "type": "zigbee_connectivity",
            "owner": {"rid": HUE_DEV_TEMP_ID, "rtype": "device"},
            "status": "connected",
            "mac_address": "00:17:88:01:00:00:00:99",
        }
        with self._lock:
            devs = self._resources.setdefault("device", [])
            if not any(item.get("id") == HUE_DEV_TEMP_ID for item in devs):
                devs.append(dev_obj)
            lights = self._resources.setdefault("light", [])
            if not any(item.get("id") == HUE_LIGHT_TEMP_ID for item in lights):
                lights.append(light_obj)
            zbs = self._resources.setdefault("zigbee_connectivity", [])
            if not any(item.get("id") == HUE_ZB_TEMP_ID for item in zbs):
                zbs.append(zb_obj)
        self.push_sse_update([dev_obj, light_obj, zb_obj], event_type="add")

    def remove_temp_light(self) -> None:
        """Remove the temporary Hue light resource and broadcast an SSE delete event."""
        with self._lock:
            for rtype, rid in (
                ("light", HUE_LIGHT_TEMP_ID),
                ("device", HUE_DEV_TEMP_ID),
                ("zigbee_connectivity", HUE_ZB_TEMP_ID),
            ):
                items = self._resources.get(rtype, [])
                self._resources[rtype] = [item for item in items if item.get("id") != rid]
        self.push_sse_update(
            [
                {"id": HUE_LIGHT_TEMP_ID, "type": "light"},
                {"id": HUE_DEV_TEMP_ID, "type": "device"},
                {"id": HUE_ZB_TEMP_ID, "type": "zigbee_connectivity"},
            ],
            event_type="delete",
        )

    def get_writes(self) -> list[WriteRecord]:
        with self._lock:
            return copy.deepcopy(self.recorded_writes)

    def clear_writes(self) -> None:
        with self._lock:
            self.recorded_writes.clear()

    def get_state(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            return copy.deepcopy(self._resources)

    def reset(self, drop_sse: bool = True) -> None:
        with self._lock:
            self._resources = _initial_hue_state()
            self.recorded_writes.clear()
            self._event_seq = 0
            clients = list(self._sse_clients) if drop_sse else []
        for q in clients:
            q.put(None)

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            clients = list(self._sse_clients)
        for q in clients:
            q.put(None)
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockHueServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


def _initial_lutron_zones() -> dict[str, dict[str, Any]]:
    return {
        "1": {"level": 100, "switched": True},
        "2": {"level": 80, "switched": False},
    }


def _initial_lutron_occupancy() -> dict[str, str]:
    return {
        "1": "Unoccupied",
        "2": "Unoccupied",
    }


class MockLutronServer:
    """TLS 1.2+ mTLS Lutron Caseta LEAP NDJSON mock server (ssl.CERT_REQUIRED)."""

    def __init__(
        self,
        ca_cert_path: str,
        ca_key_path: str,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.port = 0
        self.ca_cert_path = ca_cert_path
        self.ca_key_path = ca_key_path

        self._lock = threading.Lock()
        self._zones: dict[str, dict[str, Any]] = _initial_lutron_zones()
        self._occupancy: dict[str, str] = _initial_lutron_occupancy()
        self.recorded_writes: list[dict[str, Any]] = []
        self._clients: list[ssl.SSLSocket] = []
        self._client_locks: dict[int, threading.Lock] = {}
        self._stop_event = threading.Event()
        self._listen_sock: socket.socket | None = None
        self._ssl_ctx: ssl.SSLContext | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> "MockLutronServer":
        if self._listen_sock is not None:
            return self
        self._stop_event.clear()
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_cert_chain(certfile=self.ca_cert_path, keyfile=self.ca_key_path)
        ctx.load_verify_locations(cafile=self.ca_cert_path)
        self._ssl_ctx = ctx

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self._requested_port))
        sock.listen(16)
        sock.settimeout(0.2)
        self.port = int(sock.getsockname()[1])
        self._listen_sock = sock

        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def _accept_loop(self) -> None:
        assert self._listen_sock is not None
        assert self._ssl_ctx is not None
        while not self._stop_event.is_set():
            try:
                raw, _addr = self._listen_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._serve_client, args=(raw,), daemon=True)
            t.start()

    def _send_frame(self, conn: ssl.SSLSocket, msg: dict[str, Any]) -> None:
        line = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            write_lock = self._client_locks.get(id(conn))
        if write_lock is None:
            conn.sendall(line)
        else:
            with write_lock:
                conn.sendall(line)

    def _broadcast_frame(self, msg: dict[str, Any]) -> None:
        with self._lock:
            conns = list(self._clients)
        for conn in conns:
            try:
                self._send_frame(conn, msg)
            except OSError:
                pass

    def _serve_client(self, raw: socket.socket) -> None:
        assert self._ssl_ctx is not None
        conn: ssl.SSLSocket | None = None
        try:
            raw.settimeout(5.0)
            conn = self._ssl_ctx.wrap_socket(raw, server_side=True)
            conn.settimeout(1.0)
        except Exception:
            try:
                raw.close()
            except OSError:
                pass
            return

        with self._lock:
            self._clients.append(conn)
            self._client_locks[id(conn)] = threading.Lock()

        buf = b""
        try:
            while not self._stop_event.is_set():
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    raw_line, buf = buf.split(b"\n", 1)
                    text = raw_line.decode("utf-8", errors="replace").strip()
                    if not text:
                        continue
                    try:
                        req = json.loads(text)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(req, dict):
                        self._handle_message(conn, req)
        except (ssl.SSLError, OSError):
            pass
        finally:
            with self._lock:
                if conn in self._clients:
                    self._clients.remove(conn)
                self._client_locks.pop(id(conn), None)
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _header(
        url: str,
        status: str,
        body_type: str | None = None,
        client_tag: str | None = None,
    ) -> dict[str, Any]:
        hdr: dict[str, Any] = {"Url": url, "StatusCode": status}
        if body_type is not None:
            hdr["MessageBodyType"] = body_type
        if client_tag is not None:
            hdr["ClientTag"] = client_tag
        return hdr

    def _zone_status_obj(self, zid: str, info: dict[str, Any]) -> dict[str, Any]:
        level = int(info["level"])
        obj: dict[str, Any] = {"Zone": {"href": f"/zone/{zid}"}, "Level": level}
        if info.get("switched"):
            obj["SwitchedLevel"] = "On" if level > 0 else "Off"
        return obj

    def _zone_statuses_list(self) -> list[dict[str, Any]]:
        return [self._zone_status_obj(zid, info) for zid, info in sorted(self._zones.items())]

    def _occ_statuses_list(self) -> list[dict[str, Any]]:
        return [
            {
                "OccupancyGroup": {"href": f"/occupancygroup/{oid}"},
                "OccupancyStatus": status,
            }
            for oid, status in sorted(self._occupancy.items())
        ]

    def _handle_message(self, conn: ssl.SSLSocket, req: dict[str, Any]) -> None:
        ctype = req.get("CommuniqueType", "")
        hdr = req.get("Header") or {}
        url = str(hdr.get("Url", ""))
        tag = hdr.get("ClientTag")
        body = req.get("Body")

        if ctype == "ReadRequest":
            if url == "/area":
                resp = {
                    "CommuniqueType": "ReadResponse",
                    "Header": self._header(url, "200 OK", "MultipleAreaDefinition", tag),
                    "Body": {
                        "Areas": [
                            {
                                "href": "/area/1",
                                "Name": "Kitchen",
                                "AssociatedZones": [{"href": "/zone/1"}, {"href": "/zone/2"}],
                                "AssociatedOccupancyGroups": [{"href": "/occupancygroup/1"}],
                            },
                            {
                                "href": "/area/2",
                                "Name": "Garage",
                                "AssociatedZones": [],
                                "AssociatedOccupancyGroups": [{"href": "/occupancygroup/2"}],
                            },
                        ]
                    },
                }
            elif url == "/device":
                resp = {
                    "CommuniqueType": "ReadResponse",
                    "Header": self._header(url, "200 OK", "MultipleDeviceDefinition", tag),
                    "Body": {
                        "Devices": [
                            {
                                "href": "/device/1",
                                "Name": "Sink Light",
                                "DeviceType": "WallSwitch",
                                "LocalZones": [{"href": "/zone/1"}],
                                "AssociatedArea": {"href": "/area/1"},
                            },
                            {
                                "href": "/device/2",
                                "Name": "Under Cabinet",
                                "DeviceType": "WallDimmer",
                                "LocalZones": [{"href": "/zone/2"}],
                                "AssociatedArea": {"href": "/area/1"},
                            },
                        ]
                    },
                }
            elif url == "/zone":
                resp = {
                    "CommuniqueType": "ReadResponse",
                    "Header": self._header(url, "200 OK", "MultipleZoneDefinition", tag),
                    "Body": {
                        "Zones": [
                            {
                                "href": "/zone/1",
                                "Name": "Sink Light",
                                "ControlType": "Switched",
                                "AssociatedArea": {"href": "/area/1"},
                            },
                            {
                                "href": "/zone/2",
                                "Name": "Under Cabinet",
                                "ControlType": "Dimmed",
                                "AssociatedArea": {"href": "/area/1"},
                            },
                        ]
                    },
                }
            elif url == "/occupancygroup":
                resp = {
                    "CommuniqueType": "ReadResponse",
                    "Header": self._header(url, "200 OK", "MultipleOccupancyGroupDefinition", tag),
                    "Body": {
                        "OccupancyGroups": [
                            {
                                "href": "/occupancygroup/1",
                                "Name": "Kitchen Occupancy",
                                "AssociatedAreas": [{"href": "/area/1"}],
                                "AssociatedSensors": [],
                            },
                            {
                                "href": "/occupancygroup/2",
                                "Name": "Garage Occupancy",
                                "AssociatedAreas": [{"href": "/area/2"}],
                                "AssociatedSensors": [{"href": "/sensor/1"}],
                            },
                        ]
                    },
                }
            elif url == "/zone/status":
                with self._lock:
                    statuses = self._zone_statuses_list()
                resp = {
                    "CommuniqueType": "ReadResponse",
                    "Header": self._header(url, "200 OK", "MultipleZoneStatusMessage", tag),
                    "Body": {"ZoneStatuses": statuses},
                }
            elif url == "/occupancygroup/status":
                with self._lock:
                    statuses = self._occ_statuses_list()
                resp = {
                    "CommuniqueType": "ReadResponse",
                    "Header": self._header(url, "200 OK", "MultipleOccupancyGroupStatusMessage", tag),
                    "Body": {"OccupancyGroupStatuses": statuses},
                }
            elif url == "/server/1/status/ping":
                resp = {
                    "CommuniqueType": "ReadResponse",
                    "Header": self._header(url, "200 OK", "OnePingResponse", tag),
                    "Body": {"PingResponse": {"LEAPVersion": 1.242}},
                }
            else:
                resp = {
                    "CommuniqueType": "ExceptionResponse",
                    "Header": self._header(url, "404 NotFound", None, tag),
                    "Body": {"Message": f"unknown url: {url}"},
                }
            self._send_frame(conn, resp)
            return

        if ctype == "SubscribeRequest":
            if url == "/zone/status":
                with self._lock:
                    statuses = self._zone_statuses_list()
                resp = {
                    "CommuniqueType": "SubscribeResponse",
                    "Header": self._header(url, "200 OK", "MultipleZoneStatusMessage", tag),
                    "Body": {"ZoneStatuses": statuses},
                }
            elif url == "/occupancygroup/status":
                with self._lock:
                    statuses = self._occ_statuses_list()
                resp = {
                    "CommuniqueType": "SubscribeResponse",
                    "Header": self._header(url, "200 OK", "MultipleOccupancyGroupStatusMessage", tag),
                    "Body": {"OccupancyGroupStatuses": statuses},
                }
            else:
                resp = {
                    "CommuniqueType": "SubscribeResponse",
                    "Header": self._header(url, "200 OK", None, tag),
                    "Body": {},
                }
            self._send_frame(conn, resp)
            return

        if ctype == "CreateRequest" and url.startswith("/zone/") and url.endswith("/commandprocessor"):
            parts = url.strip("/").split("/")
            zid = parts[1] if len(parts) == 3 else ""
            with self._lock:
                self.recorded_writes.append(copy.deepcopy(req))
                zone_info = self._zones.get(zid)
                if zone_info is None:
                    self._send_frame(
                        conn,
                        {
                            "CommuniqueType": "ExceptionResponse",
                            "Header": self._header(url, "404 NotFound", None, tag),
                            "Body": {"Message": f"unknown zone: {zid}"},
                        },
                    )
                    return
                level = self._extract_level(body)
                if level is not None:
                    zone_info["level"] = max(0, min(100, int(level)))
                status_obj = self._zone_status_obj(zid, zone_info)

            create_resp = {
                "CommuniqueType": "CreateResponse",
                "Header": self._header(url, "200 OK", "OneZoneStatusMessage", tag),
                "Body": {"ZoneStatus": status_obj},
            }
            push_msg = {
                "CommuniqueType": "ReadResponse",
                "Header": self._header(f"/zone/{zid}/status", "200 OK", "OneZoneStatusMessage", None),
                "Body": {"ZoneStatus": status_obj},
            }
            self._send_frame(conn, create_resp)
            self._broadcast_frame(push_msg)
            return

        self._send_frame(
            conn,
            {
                "CommuniqueType": "ExceptionResponse",
                "Header": self._header(url, "400 BadRequest", None, tag),
                "Body": {"Message": f"unsupported message: {ctype} {url}"},
            },
        )

    @staticmethod
    def _extract_level(body: Any) -> int | None:
        if not isinstance(body, dict):
            return None
        cmd = body.get("Command")
        if not isinstance(cmd, dict):
            return None
        params = cmd.get("Parameter")
        if isinstance(params, list):
            for entry in params:
                if isinstance(entry, dict) and entry.get("Type") == "Level" and "Value" in entry:
                    return int(round(float(entry["Value"])))
        return None

    def get_writes(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self.recorded_writes)

    def clear_writes(self) -> None:
        with self._lock:
            self.recorded_writes.clear()

    def get_zone_levels(self) -> dict[str, int]:
        with self._lock:
            return {zid: int(info["level"]) for zid, info in self._zones.items()}

    def set_occupancy(self, group_id: str, status: str, broadcast: bool = True) -> None:
        """Update an occupancy group's status ('Occupied'/'Unoccupied') and optionally push to LEAP clients."""
        with self._lock:
            self._occupancy[group_id] = status
        if broadcast:
            push_msg = {
                "CommuniqueType": "ReadResponse",
                "Header": self._header(
                    "/occupancygroup/status",
                    "200 OK",
                    "MultipleOccupancyGroupStatusMessage",
                    None,
                ),
                "Body": {
                    "OccupancyGroupStatuses": [
                        {
                            "OccupancyGroup": {"href": f"/occupancygroup/{group_id}"},
                            "OccupancyStatus": status,
                        }
                    ]
                },
            }
            self._broadcast_frame(push_msg)

    def reset(self, drop_clients: bool = True) -> None:
        with self._lock:
            self._zones = _initial_lutron_zones()
            self._occupancy = _initial_lutron_occupancy()
            self.recorded_writes.clear()
            conns = list(self._clients) if drop_clients else []
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop_event.set()
        if self._listen_sock is not None:
            try:
                self._listen_sock.close()
            except OSError:
                pass
            self._listen_sock = None
        self.reset(drop_clients=True)
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockLutronServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


class MockWeatherServer:
    """Ephemeral HTTP Met.no Locationforecast 2.0 compact JSON mock server."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self._requested_port = port
        self.port = 0
        self._lock = threading.Lock()
        self.recorded_requests: list[HttpRequestRecord] = []
        self._server: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def _payload(self) -> dict[str, Any]:
        now = _utc_iso()
        return {
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": [-122.4194, 37.7749, 10]},
            "properties": {
                "meta": {
                    "updated_at": now,
                    "units": {
                        "air_temperature": "celsius",
                        "relative_humidity": "%",
                        "wind_speed": "m/s",
                    },
                },
                "timeseries": [
                    {
                        "time": now,
                        "data": {
                            "instant": {
                                "details": {
                                    "air_temperature": 18.5,
                                    "relative_humidity": 62.0,
                                    "wind_speed": 3.4,
                                }
                            },
                            "next_1_hours": {
                                "summary": {"symbol_code": "clearsky_day"},
                                "details": {"precipitation_amount": 0.0},
                            },
                        },
                    }
                ],
            },
        }

    def start(self) -> "MockWeatherServer":
        if self._server is not None:
            return self
        parent = self

        class WeatherHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.recorded_requests.append(("GET", self.path, hdrs, b""))
                parsed = urlparse(self.path)
                if parsed.path in ("/", "/weatherapi/locationforecast/2.0/compact"):
                    raw = json.dumps(parent._payload(), separators=(",", ":")).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    raw = b'{"error":"not found"}'
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                self.close_connection = True

        self._server = _QuietThreadingHTTPServer((self.host, self._requested_port), WeatherHandler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockWeatherServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


class MockSun:
    """Built-in, zero-network solar adapter fixture descriptor."""

    latitude: float = 37.7749
    longitude: float = -122.4194
    clock_glob: str = "/adapters/clock/**"
    emit_on_start: bool = True

    def __init__(
        self,
        latitude: float = 37.7749,
        longitude: float = -122.4194,
        clock_glob: str = "/adapters/clock/**",
        emit_on_start: bool = True,
    ) -> None:
        self.latitude = latitude
        self.longitude = longitude
        self.clock_glob = clock_glob
        self.emit_on_start = emit_on_start

    def config_toml(self) -> str:
        emit = "true" if self.emit_on_start else "false"
        return "\n".join(
            [
                "[sun]",
                "enabled = true",
                f"latitude = {self.latitude}",
                f"longitude = {self.longitude}",
                f'clock_glob = "{self.clock_glob}"',
                f"emit_on_start = {emit}",
                "",
            ]
        )


HttpRouteHandler = Callable[[str, str, dict[str, str], bytes], tuple[int, Any]]


class MockHttpServer:
    """Generic HTTPS TLS 1.2+ mock server for optional Sunrun/Nest/Aladdin hooks."""

    def __init__(
        self,
        cert_path: str,
        key_path: str,
        routes: dict[tuple[str, str], tuple[int, Any]] | None = None,
        handler: HttpRouteHandler | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.port = 0
        self.cert_path = cert_path
        self.key_path = key_path
        self._lock = threading.Lock()
        self.routes: dict[tuple[str, str], tuple[int, Any]] = dict(routes or {})
        self.handler = handler
        self.recorded_requests: list[HttpRequestRecord] = []
        self._server: _TlsThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"https://{self.host}:{self.port}"

    def set_route(self, method: str, path: str, status: int, body: Any) -> None:
        with self._lock:
            self.routes[(method.upper(), path)] = (status, body)

    def clear_requests(self) -> None:
        with self._lock:
            self.recorded_requests.clear()

    def get_requests(self) -> list[HttpRequestRecord]:
        with self._lock:
            return list(self.recorded_requests)

    def start(self) -> "MockHttpServer":
        if self._server is not None:
            return self
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=self.cert_path, keyfile=self.key_path)
        handler_cls = _make_http_route_handler(self)
        self._server = _TlsThreadingHTTPServer((self.host, self._requested_port), handler_cls, ctx)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockHttpServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


def _make_http_route_handler(parent: Any) -> type[http.server.BaseHTTPRequestHandler]:
    class GenericHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            parsed = urlparse(self.path)
            with parent._lock:
                parent.recorded_requests.append((method, self.path, hdrs, raw_body))
                route = parent.routes.get((method, parsed.path))
                cb = parent.handler
            if cb is not None:
                status, resp_body = cb(method, self.path, hdrs, raw_body)
            elif route is not None:
                status, resp_body = route
            else:
                status, resp_body = 404, {"error": "not found", "path": parsed.path}

            if isinstance(resp_body, (bytes, bytearray)):
                raw = bytes(resp_body)
                ctype = "application/octet-stream"
            elif isinstance(resp_body, str):
                raw = resp_body.encode("utf-8")
                ctype = "text/plain; charset=utf-8"
            else:
                raw = json.dumps(resp_body, separators=(",", ":")).encode("utf-8")
                ctype = "application/json"

            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_PUT(self) -> None:
            self._dispatch("PUT")

        def do_PATCH(self) -> None:
            self._dispatch("PATCH")

        def do_DELETE(self) -> None:
            self._dispatch("DELETE")

    return GenericHandler


class MockPlainHttpServer:
    """Generic plaintext HTTP/1.1 mock server for loopback OAuth token and LAN HTTP checks."""

    def __init__(
        self,
        routes: dict[tuple[str, str], tuple[int, Any]] | None = None,
        handler: HttpRouteHandler | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.port = 0
        self._lock = threading.Lock()
        self.routes: dict[tuple[str, str], tuple[int, Any]] = dict(routes or {})
        self.handler = handler
        self.recorded_requests: list[HttpRequestRecord] = []
        self._server: _QuietThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def set_route(self, method: str, path: str, status: int, body: Any) -> None:
        with self._lock:
            self.routes[(method.upper(), path)] = (status, body)

    def clear_requests(self) -> None:
        with self._lock:
            self.recorded_requests.clear()

    def get_requests(self) -> list[HttpRequestRecord]:
        with self._lock:
            return list(self.recorded_requests)

    def start(self) -> "MockPlainHttpServer":
        if self._server is not None:
            return self
        handler_cls = _make_http_route_handler(self)
        self._server = _QuietThreadingHTTPServer((self.host, self._requested_port), handler_cls)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockPlainHttpServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


class InsteonPlmResponder:
    """Thread-safe Insteon 2413S PLM binary frame state machine shared by PTY and TCP mocks."""

    def __init__(
        self,
        plm_addr: bytes = INSTEON_PLM_ADDR,
        initial_levels: dict[bytes, int] | None = None,
    ) -> None:
        if len(plm_addr) != 3:
            raise ValueError("plm_addr must be 3 bytes")
        self.plm_addr = bytes(plm_addr)
        self._initial_levels: dict[bytes, int] = (
            {bytes(k): int(v) for k, v in initial_levels.items()}
            if initial_levels is not None
            else {INSTEON_DIMMER_ADDR: 0x80}
        )
        self._lock = threading.Lock()
        self._levels: dict[bytes, int] = dict(self._initial_levels)
        self._rx_buf = bytearray()
        self.recorded_frames: list[bytes] = []
        self.recorded_writes: list[bytes] = []

    def feed(self, data: bytes) -> list[bytes]:
        """Consume raw bytes from the host and return PLM reply frames in wire order."""
        if not data:
            return []
        replies: list[bytes] = []
        with self._lock:
            self._rx_buf.extend(data)
            while self._rx_buf:
                if self._rx_buf[0] != 0x02:
                    idx = self._rx_buf.find(b"\x02")
                    if idx < 0:
                        self._rx_buf.clear()
                        break
                    del self._rx_buf[:idx]
                if len(self._rx_buf) < 2:
                    break
                cmd = self._rx_buf[1]
                if cmd == 0x60:
                    frame = bytes(self._rx_buf[:2])
                    del self._rx_buf[:2]
                    self.recorded_frames.append(frame)
                    # IM Info: 0x02 0x60 <id3> <devcat=0x03> <subcat=0x15> <fw=0x9E> <ACK=0x06>
                    replies.append(b"\x02\x60" + self.plm_addr + b"\x03\x15\x9e\x06")
                elif cmd in (0x69, 0x6A):
                    frame = bytes(self._rx_buf[:2])
                    del self._rx_buf[:2]
                    self.recorded_frames.append(frame)
                    # Empty / end of ALL-Link database: 0x02 <cmd> 0x15 (NAK)
                    replies.append(bytes([0x02, cmd, 0x15]))
                elif cmd == 0x62:
                    if len(self._rx_buf) < 6:
                        break
                    flags = self._rx_buf[5]
                    frame_len = 22 if (flags & 0x10) else 8
                    if len(self._rx_buf) < frame_len:
                        break
                    frame = bytes(self._rx_buf[:frame_len])
                    del self._rx_buf[:frame_len]
                    self.recorded_frames.append(frame)
                    # PLM command echo ACK
                    replies.append(frame + b"\x06")
                    if frame_len == 8:
                        to_addr = frame[2:5]
                        cmd1 = frame[6]
                        cmd2 = frame[7]
                        if cmd1 == 0x19:
                            # Status request -> DirectAck (flags 0x2F) with ALDB delta 0x13 and level in cmd2
                            lvl = self._levels.get(to_addr, 0x80) & 0xFF
                            replies.append(b"\x02\x50" + to_addr + self.plm_addr + b"\x2f\x13" + bytes([lvl]))
                        elif cmd1 == 0x11:
                            self.recorded_writes.append(frame)
                            self._levels[to_addr] = cmd2 & 0xFF
                            replies.append(b"\x02\x50" + to_addr + self.plm_addr + b"\x2f\x11" + bytes([cmd2]))
                        elif cmd1 == 0x13:
                            self.recorded_writes.append(frame)
                            self._levels[to_addr] = 0x00
                            replies.append(b"\x02\x50" + to_addr + self.plm_addr + b"\x2f\x13" + bytes([cmd2]))
                        elif cmd1 == 0x10:
                            replies.append(b"\x02\x50" + to_addr + self.plm_addr + b"\x2f\x10\x00")
                else:
                    # Unknown host command byte after STX; drop STX and resync.
                    del self._rx_buf[:1]
        return replies

    def get_frames(self) -> list[bytes]:
        with self._lock:
            return list(self.recorded_frames)

    def get_writes(self) -> list[bytes]:
        with self._lock:
            return list(self.recorded_writes)

    def clear_writes(self) -> None:
        with self._lock:
            self.recorded_writes.clear()

    def clear_frames(self) -> None:
        with self._lock:
            self.recorded_frames.clear()

    def reset(self) -> None:
        with self._lock:
            self._levels = dict(self._initial_levels)
            self._rx_buf.clear()
            self.recorded_frames.clear()
            self.recorded_writes.clear()


class MockInsteonPlmPty:
    """Insteon 2413S PLM mock attached to a POSIX pseudo-terminal pair (raw 8N1, no tcp:// needed)."""

    def __init__(
        self,
        plm_addr: bytes = INSTEON_PLM_ADDR,
        initial_levels: dict[bytes, int] | None = None,
    ) -> None:
        self.responder = InsteonPlmResponder(plm_addr=plm_addr, initial_levels=initial_levels)
        self._master_fd: int | None = None
        self._slave_fd: int | None = None
        self.slave_path: str = ""
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @staticmethod
    def _configure_raw(fd: int) -> None:
        if _termios is None:
            return
        attrs = _termios.tcgetattr(fd)
        attrs[0] &= ~(
            _termios.IGNBRK
            | _termios.BRKINT
            | _termios.PARMRK
            | _termios.ISTRIP
            | _termios.INLCR
            | _termios.IGNCR
            | _termios.ICRNL
            | _termios.IXON
        )
        attrs[1] &= ~_termios.OPOST
        attrs[2] &= ~(_termios.CSIZE | _termios.PARENB)
        attrs[2] |= _termios.CS8
        attrs[3] &= ~(_termios.ECHO | _termios.ECHONL | _termios.ICANON | _termios.ISIG | _termios.IEXTEN)
        attrs[6][_termios.VMIN] = 1
        attrs[6][_termios.VTIME] = 0
        _termios.tcsetattr(fd, _termios.TCSANOW, attrs)

    def start(self) -> "MockInsteonPlmPty":
        if _pty is None or _termios is None:
            raise RuntimeError("POSIX pty/termios modules are unavailable on this platform")
        master_fd, slave_fd = _pty.openpty()
        try:
            self._configure_raw(slave_fd)
            slave_path = os.ttyname(slave_fd)
            os.set_blocking(master_fd, False)
        except Exception:
            os.close(master_fd)
            os.close(slave_fd)
            raise
        self._master_fd = master_fd
        self._slave_fd = slave_fd
        self.slave_path = slave_path
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self

    def _write_all(self, fd: int, payload: bytes) -> None:
        view = memoryview(payload)
        written = 0
        deadline = time.monotonic() + 2.0
        while written < len(payload) and not self._stop_event.is_set():
            try:
                n = os.write(fd, view[written:])
                if n > 0:
                    written += n
                    continue
            except BlockingIOError:
                pass
            except OSError:
                return
            if time.monotonic() >= deadline:
                return
            try:
                select.select([], [fd], [], 0.02)
            except (OSError, ValueError):
                return

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set():
            fd = self._master_fd
            if fd is None:
                return
            try:
                readable, _, _ = select.select([fd], [], [], 0.05)
            except (OSError, ValueError):
                return
            if not readable:
                continue
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue
            except OSError:
                time.sleep(0.02)
                continue
            if not chunk:
                continue
            replies = self.responder.feed(chunk)
            for idx, reply in enumerate(replies):
                if idx > 0 and self._stop_event.wait(0.01):
                    return
                self._write_all(fd, reply)

    def get_frames(self) -> list[bytes]:
        return self.responder.get_frames()

    def get_writes(self) -> list[bytes]:
        return self.responder.get_writes()

    def clear_writes(self) -> None:
        self.responder.clear_writes()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        for attr in ("_master_fd", "_slave_fd"):
            fd = getattr(self, attr)
            setattr(self, attr, None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def __enter__(self) -> "MockInsteonPlmPty":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


class MockInsteonPlmServer:
    """Insteon 2413S PLM TCP (ser2net-style) mock server on 127.0.0.1:<ephemeral>."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        plm_addr: bytes = INSTEON_PLM_ADDR,
        initial_levels: dict[bytes, int] | None = None,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.port = 0
        self.responder = InsteonPlmResponder(plm_addr=plm_addr, initial_levels=initial_levels)
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()
        self._clients: list[socket.socket] = []
        self._stop_event = threading.Event()
        self._accept_thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"tcp://{self.host}:{self.port}"

    def start(self) -> "MockInsteonPlmServer":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self._requested_port))
        sock.listen(8)
        sock.settimeout(0.2)
        self._sock = sock
        self.port = int(sock.getsockname()[1])
        self._stop_event.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        return self

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._clients.append(conn)
            threading.Thread(target=self._serve_client, args=(conn,), daemon=True).start()

    def _serve_client(self, conn: socket.socket) -> None:
        conn.settimeout(0.2)
        try:
            while not self._stop_event.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                replies = self.responder.feed(chunk)
                for idx, reply in enumerate(replies):
                    if idx > 0 and self._stop_event.wait(0.01):
                        return
                    try:
                        conn.sendall(reply)
                    except OSError:
                        return
        finally:
            with self._lock:
                if conn in self._clients:
                    self._clients.remove(conn)
            try:
                conn.close()
            except OSError:
                pass

    def get_frames(self) -> list[bytes]:
        return self.responder.get_frames()

    def get_writes(self) -> list[bytes]:
        return self.responder.get_writes()

    def clear_writes(self) -> None:
        self.responder.clear_writes()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        with self._lock:
            clients = list(self._clients)
            self._clients.clear()
        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=3.0)
            self._accept_thread = None

    def __enter__(self) -> "MockInsteonPlmServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()
