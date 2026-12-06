"""Starter bounded device template for TRAPSIG (Schema v1.0, per-IP state, live settings)."""

from __future__ import annotations

import asyncio
import hmac
import html
import json
import os
import secrets
import signal
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

DEVICE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")
WEB_DIR = DEVICE_DIR / "web"

FIELD_CAPS = {
    "username": 128,
    "password": 128,
    "command": 512,
    "method": 16,
    "path": 512,
    "user_agent": 256,
    "details": 1024,
}


def sanitize_text(value: str | None, max_len: int) -> str | None:
    if value is None:
        return None
    cleaned = "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127)
    return cleaned[:max_len]


def load_settings(path: Path | None = None) -> dict[str, Any]:
    target = path or Path(os.environ.get("TRAPSIG_SETTINGS_FILE", DEFAULT_SETTINGS_PATH))
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Device settings must be a mapping")
    return data


def service_port(settings: dict[str, Any], name: str, fallback: int) -> int:
    for svc in settings.get("services", []):
        if svc.get("name") == name:
            return int(svc["port"])
    return fallback


class EventLogger:
    """Append-only JSONL emitter conforming to TRAPSIG schema v1.0."""

    def __init__(self, log_path: Path, sensor_id: str, device_id: str, device_ip: str) -> None:
        self.log_path = log_path
        self.sensor_id = sensor_id
        self.device_id = device_id
        self.device_ip = device_ip
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def emit(
        self,
        *,
        src_ip: str,
        src_port: int,
        dst_port: int,
        transport: str,
        protocol: str,
        connection_id: str,
        event_type: str,
        outcome: str,
        **optional: str | None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "schema_version": "1.0",
            "event_id": str(uuid.uuid4()),
            "event_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "sensor_id": self.sensor_id,
            "device_id": self.device_id,
            "device_ip": self.device_ip,
            "src_ip": src_ip,
            "src_port": int(src_port),
            "dst_port": int(dst_port),
            "transport": transport,
            "protocol": protocol,
            "connection_id": connection_id,
            "event_type": event_type,
            "outcome": outcome,
        }
        for key, val in optional.items():
            if val is None or val == "":
                continue
            record[key] = sanitize_text(str(val), FIELD_CAPS.get(key, 256))
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, separators=(",", ":")) + "\n")
        return record


class ConnectionLimiter:
    """Bound simultaneous connections per source IP."""

    def __init__(self, max_per_ip: int) -> None:
        self.max_per_ip = max(1, max_per_ip)
        self._counts: dict[str, int] = {}

    def acquire(self, ip: str) -> bool:
        current = self._counts.get(ip, 0)
        if current >= self.max_per_ip:
            return False
        self._counts[ip] = current + 1
        return True

    def release(self, ip: str) -> None:
        current = self._counts.get(ip, 0)
        if current <= 1:
            self._counts.pop(ip, None)
        else:
            self._counts[ip] = current - 1


@dataclass
class AttackerState:
    hostname: str
    reboot_until: float = 0.0
    last_seen: float = field(default_factory=time.monotonic)


class AttackerStateStore:
    """Bounded per-IP fake state with 1-hour default TTL."""

    def __init__(self, ttl_s: float = 3600.0, max_ips: int = 256) -> None:
        self.ttl_s = max(1.0, float(ttl_s))
        self.max_ips = max(1, int(max_ips))
        self._states: dict[str, AttackerState] = {}

    def get(self, src_ip: str, settings: dict[str, Any]) -> AttackerState:
        now = time.monotonic()
        expired = [ip for ip, st in self._states.items() if now - st.last_seen > self.ttl_s]
        for ip in expired:
            self._states.pop(ip, None)
        existing = self._states.get(src_ip)
        if existing is not None:
            existing.last_seen = now
            return existing
        while len(self._states) >= self.max_ips:
            oldest = min(self._states.items(), key=lambda item: item[1].last_seen)[0]
            self._states.pop(oldest, None)
        st = AttackerState(hostname=str(settings.get("hostname", "device")), last_seen=now)
        self._states[src_ip] = st
        return st


class TemplateDevice:
    """Async starter HTTP device; extend with device-specific protocols and pages."""

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        settings_path: Path | None = None,
    ) -> None:
        self.settings_path = settings_path
        self._settings_mtime = -1.0
        self.settings = settings if settings is not None else load_settings(settings_path)
        if self.settings_path and self.settings_path.exists():
            self._settings_mtime = self.settings_path.stat().st_mtime
        self.logger = logger
        self.web_dir = web_dir
        self.http_port_target = (
            http_port_override if http_port_override is not None else service_port(self.settings, "http", 80)
        )
        limits = self.settings.get("limits", {})
        self.max_header_bytes = int(limits.get("max_header_bytes", 4096))
        self.max_body_bytes = int(limits.get("max_body_bytes", 16384))
        self.timeout_s = float(limits.get("connection_timeout_s", 10))
        self.limiter = ConnectionLimiter(int(limits.get("max_conns_per_ip", 20)))
        self.states = AttackerStateStore(
            ttl_s=float(limits.get("state_ttl_s", 3600)),
            max_ips=int(limits.get("max_tracked_ips", 256)),
        )
        self._sessions: dict[str, tuple[str, float]] = {}
        self._server: asyncio.AbstractServer | None = None
        self.http_port = self.http_port_target

    def _refresh_settings(self) -> dict[str, Any]:
        if self.settings_path and self.settings_path.exists():
            mtime = self.settings_path.stat().st_mtime
            if mtime != self._settings_mtime:
                self.settings = load_settings(self.settings_path)
                self._settings_mtime = mtime
                self._sessions.clear()
        return self.settings

    def _render(self, filename: str, state: AttackerState | None = None, extra: dict[str, str] | None = None) -> bytes:
        s = self._refresh_settings()
        tpl = (self.web_dir / filename).read_text(encoding="utf-8")
        vals = {
            "VENDOR": html.escape(str(s.get("vendor", "")), quote=True),
            "MODEL": html.escape(str(s.get("model", "")), quote=True),
            "FIRMWARE": html.escape(str(s.get("firmware", "")), quote=True),
            "SERIAL": html.escape(str(s.get("serial", "")), quote=True),
            "HOSTNAME": html.escape(state.hostname if state else str(s.get("hostname", "")), quote=True),
            "DEVICE_IP": html.escape(self.logger.device_ip, quote=True),
            "NOTICE_BLOCK": "",
        }
        if extra:
            vals.update(extra)
        for k, v in vals.items():
            tpl = tpl.replace("{{" + k + "}}", v)
        return tpl.encode("utf-8")

    @staticmethod
    def _http_response(
        status: int,
        reason: str,
        body: bytes,
        extra_headers: list[str] | None = None,
    ) -> bytes:
        hdrs = [
            f"HTTP/1.1 {status} {reason}",
            "Server: lighttpd/1.4.67",
            "Content-Type: text/html; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Connection: close",
        ]
        if extra_headers:
            hdrs.extend(extra_headers)
        return ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body

    def _error_page(self, code: int, title: str, message: str) -> bytes:
        return self._http_response(
            code, title,
            self._render("error.html", extra={"STATUS_CODE": str(code), "STATUS_TITLE": title, "MESSAGE": html.escape(message)}),
        )

    async def _read_http(self, reader: asyncio.StreamReader) -> tuple[str, str, dict[str, str], bytes] | None:
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = await asyncio.wait_for(reader.read(1024), timeout=self.timeout_s)
            if not chunk:
                return None
            buf.extend(chunk)
            if len(buf) > self.max_header_bytes:
                raise ValueError("header too large")
        header_raw, rest = bytes(buf).split(b"\r\n\r\n", 1)
        lines = header_raw.decode("latin-1", errors="replace").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            raise ValueError("malformed request line")
        headers = {
            k.strip().lower(): v.strip()
            for line in lines[1:] if ":" in line
            for k, _, v in [line.partition(":")]
        }
        raw_cl = headers.get("content-length", "0").strip() or "0"
        if not raw_cl.isdigit():
            raise ValueError("invalid content-length")
        cl = int(raw_cl)
        if cl > self.max_body_bytes:
            raise ValueError("body too large")
        body = bytearray(rest)
        while len(body) < cl:
            chunk = await asyncio.wait_for(reader.read(cl - len(body)), timeout=self.timeout_s)
            if not chunk:
                break
            body.extend(chunk)
        return parts[0].upper(), parts[1], headers, bytes(body[:cl])

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        conn_id = f"http-{uuid.uuid4().hex[:12]}"
        try:
            req = await self._read_http(reader)
            if req is None:
                return
            method, raw_path, headers, body = req
            path = urllib.parse.urlsplit(raw_path).path or "/"
            ua = headers.get("user-agent")
            s = self._refresh_settings()
            st = self.states.get(src_ip, s)

            cookie = headers.get("cookie", "")
            authed = False
            for part in cookie.split(";"):
                k, _, v = part.strip().partition("=")
                if k == "DEV_SID" and v in self._sessions:
                    owner, exp = self._sessions[v]
                    if owner == src_ip and exp >= time.monotonic():
                        authed = True

            if method == "GET" and path in ("/", "/login"):
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="http_request", outcome="success", method=method, path=raw_path, user_agent=ua,
                )
                resp = self._http_response(200, "OK", self._render("status.html" if (authed and path == "/") else "login.html", st))
            elif method == "POST" and path == "/login":
                form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
                u, p = (form.get("username") or [""])[0], (form.get("password") or [""])[0]
                creds = s.get("credentials", {})
                ok = hmac.compare_digest(u, str(creds.get("username", ""))) and hmac.compare_digest(p, str(creds.get("password", "")))
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="auth_attempt", outcome="success" if ok else "failure",
                    username=u, password=p, method=method, path=raw_path, user_agent=ua,
                )
                if ok:
                    sid = secrets.token_hex(16)
                    self._sessions[sid] = (src_ip, time.monotonic() + 3600.0)
                    resp = self._http_response(302, "Found", b"", [f"Set-Cookie: DEV_SID={sid}; Path=/; HttpOnly", "Location: /status"])
                else:
                    resp = self._http_response(
                        401, "Unauthorized",
                        self._render("login.html", st, {"NOTICE_BLOCK": '<div class="err">Invalid credentials.</div>'}),
                    )
            elif method == "GET" and path == "/logout":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="http_request", outcome="success", method=method, path=raw_path, user_agent=ua,
                )
                resp = self._http_response(302, "Found", b"", ["Set-Cookie: DEV_SID=deleted; Path=/; Max-Age=0", "Location: /"])
            elif method == "GET" and path == "/status":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="http_request", outcome="success" if authed else "failure",
                    method=method, path=raw_path, user_agent=ua,
                )
                resp = (
                    self._http_response(200, "OK", self._render("status.html", st))
                    if authed else self._http_response(302, "Found", b"", ["Location: /"])
                )
            else:
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="http_request", outcome="failure", method=method, path=raw_path, user_agent=ua,
                )
                resp = self._error_page(404, "Not Found", "The requested resource was not found.")
            writer.write(resp)
            await writer.drain()
        except Exception:
            try:
                writer.write(self._error_page(400, "Bad Request", "Malformed request."))
                await writer.drain()
            except Exception:
                pass
        finally:
            self.limiter.release(src_ip)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self, host: str = "0.0.0.0") -> None:
        self._server = await asyncio.start_server(self._handle_http, host, self.http_port_target)
        self.http_port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


async def run_forever() -> None:
    settings_path = Path(os.environ.get("TRAPSIG_SETTINGS_FILE", DEFAULT_SETTINGS_PATH))
    settings = load_settings(settings_path)
    logger = EventLogger(
        log_path=Path(os.environ.get("TRAPSIG_LOG_FILE", DEFAULT_LOG_PATH)),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "pi"),
        device_id=str(settings.get("id", "template-device")),
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    device = TemplateDevice(settings, logger, settings_path=settings_path)
    await device.start("0.0.0.0")
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    await stop_event.wait()
    await device.stop()


if __name__ == "__main__":
    asyncio.run(run_forever())
