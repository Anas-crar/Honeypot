"""Bounded HTTP and RTSP service for the ip-camera device."""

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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

DEVICE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")
WEB_DIR = DEVICE_DIR / "web"

# Minimal valid 1x1 baseline JPEG frame (Stage 2 upgrades this to a dynamic timestamped JPEG).
MINIMAL_JPEG = (
    b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    b"\xff\xdb\x00C\x00\x03\x02\x02\x03\x02\x02\x03\x03\x03\x03\x04\x03\x03\x04"
    b"\x05\x08\x05\x05\x04\x04\x05\n\x07\x07\x06\x08\x0c\n\x0c\x0c\x0b\n\x0b\x0b"
    b"\r\x0e\x12\x10\r\x0e\x11\x0e\x0b\x0b\x10\x16\x10\x11\x13\x14\x15\x15\x15"
    b"\x0c\x0f\x17\x18\x16\x14\x18\x12\x14\x15\x14\xff\xc0\x00\x0b\x08\x00\x01"
    b"\x00\x01\x01\x01\x11\x00\xff\xc4\x00\x14\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\t\xff\xc4\x00\x14\x10\x01\x00\x00\x00"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xda\x00\x08\x01"
    b"\x01\x00\x00?\x00\xd2\xcf \xff\xd9"
)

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
    """Strip ASCII control characters and enforce length limit."""
    if value is None:
        return None
    cleaned = "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127)
    return cleaned[:max_len]


def load_settings(path: Path | None = None) -> dict[str, Any]:
    """Load effective device settings from YAML or JSON."""
    target = path or Path(os.environ.get("TRAPSIG_SETTINGS_FILE", DEFAULT_SETTINGS_PATH))
    raw = target.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError("Device settings must be a mapping")
    return data


def service_port(settings: dict[str, Any], name: str, fallback: int) -> int:
    """Read a service port from settings without hard-coding elsewhere."""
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
            cap = FIELD_CAPS.get(key, 256)
            record[key] = sanitize_text(str(val), cap)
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


class CameraDevice:
    """Async HTTP + RTSP server backed solely by device settings."""

    def __init__(
        self,
        settings: dict[str, Any],
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        rtsp_port_override: int | None = None,
    ) -> None:
        self.settings = settings
        self.logger = logger
        self.web_dir = web_dir
        self.http_port_target = (
            http_port_override if http_port_override is not None else service_port(settings, "http", 80)
        )
        self.rtsp_port_target = (
            rtsp_port_override if rtsp_port_override is not None else service_port(settings, "rtsp", 554)
        )
        limits = settings.get("limits", {})
        self.max_header_bytes = int(limits.get("max_header_bytes", 4096))
        self.max_body_bytes = int(limits.get("max_body_bytes", 4096))
        self.timeout_s = float(limits.get("connection_timeout_s", 10))
        self.limiter = ConnectionLimiter(int(limits.get("max_conns_per_ip", 20)))
        self._sessions: dict[str, tuple[str, float]] = {}
        self._http_server: asyncio.AbstractServer | None = None
        self._rtsp_server: asyncio.AbstractServer | None = None
        self.http_port: int = self.http_port_target
        self.rtsp_port: int = self.rtsp_port_target

    def _render(self, filename: str, extra: dict[str, str] | None = None) -> bytes:
        tpl = (self.web_dir / filename).read_text(encoding="utf-8")
        values = {
            "VENDOR": html.escape(str(self.settings.get("vendor", ""))),
            "MODEL": html.escape(str(self.settings.get("model", ""))),
            "FIRMWARE": html.escape(str(self.settings.get("firmware", ""))),
            "SERIAL": html.escape(str(self.settings.get("serial", ""))),
            "HOSTNAME": html.escape(str(self.settings.get("hostname", ""))),
            "DEVICE_IP": html.escape(self.logger.device_ip),
            "ERROR_BLOCK": "",
        }
        if extra:
            values.update(extra)
        for k, v in values.items():
            tpl = tpl.replace("{{" + k + "}}", v)
        return tpl.encode("utf-8")

    def _valid_session(self, cookie_header: str, src_ip: str) -> bool:
        now = time.monotonic()
        expired = [tok for tok, (_, exp) in self._sessions.items() if exp < now]
        for tok in expired:
            self._sessions.pop(tok, None)
        for part in cookie_header.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "CAM_SID" and v in self._sessions:
                owner_ip, exp = self._sessions[v]
                if owner_ip == src_ip and exp >= now:
                    return True
        return False

    def _create_session(self, src_ip: str) -> str:
        # Cap total stored sessions so memory cannot grow unbounded.
        if len(self._sessions) >= 512:
            oldest = min(self._sessions.items(), key=lambda item: item[1][1])[0]
            self._sessions.pop(oldest, None)
        token = secrets.token_hex(16)
        self._sessions[token] = (src_ip, time.monotonic() + 3600.0)
        return token

    async def _read_http_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, str, dict[str, str], bytes] | None:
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
        method = parts[0].upper()
        path = parts[1]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        content_len = min(int(headers.get("content-length", "0") or 0), self.max_body_bytes + 1)
        if content_len > self.max_body_bytes:
            raise ValueError("body too large")
        body = bytearray(rest)
        while len(body) < content_len:
            chunk = await asyncio.wait_for(reader.read(content_len - len(body)), timeout=self.timeout_s)
            if not chunk:
                break
            body.extend(chunk)
        return method, path, headers, bytes(body[:content_len])

    @staticmethod
    def _http_response(
        status: int,
        reason: str,
        body: bytes,
        content_type: str = "text/html; charset=utf-8",
        extra_headers: list[str] | None = None,
    ) -> bytes:
        hdrs = [
            f"HTTP/1.1 {status} {reason}",
            "Server: lighttpd/1.4.67",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Connection: close",
        ]
        if extra_headers:
            hdrs.extend(extra_headers)
        return ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        conn_id = f"http-{uuid.uuid4().hex[:12]}"
        try:
            req = await self._read_http_request(reader)
            if req is None:
                return
            method, raw_path, headers, body = req
            path = urllib.parse.urlsplit(raw_path).path or "/"
            ua = headers.get("user-agent")
            cookie = headers.get("cookie", "")
            authed = self._valid_session(cookie, src_ip)

            if method == "GET" and path in ("/", "/login"):
                if authed and path == "/":
                    resp = self._http_response(200, "OK", self._render("status.html"))
                else:
                    resp = self._http_response(200, "OK", self._render("login.html"))
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="http_request", outcome="success",
                    method=method, path=raw_path, user_agent=ua,
                )
            elif method == "POST" and path == "/login":
                form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
                username = (form.get("username") or [""])[0]
                password = (form.get("password") or [""])[0]
                creds = self.settings.get("credentials", {})
                ok = hmac.compare_digest(username, str(creds.get("username", ""))) and hmac.compare_digest(
                    password, str(creds.get("password", ""))
                )
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="auth_attempt", outcome="success" if ok else "failure",
                    username=username, password=password, method=method, path=raw_path, user_agent=ua,
                )
                if ok:
                    sid = self._create_session(src_ip)
                    resp = self._http_response(
                        302, "Found", b"",
                        extra_headers=[f"Set-Cookie: CAM_SID={sid}; Path=/; HttpOnly", "Location: /status"],
                    )
                else:
                    err = '<div class="err">Invalid username or password.</div>'
                    resp = self._http_response(401, "Unauthorized", self._render("login.html", {"ERROR_BLOCK": err}))
            elif method == "GET" and path == "/status":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="http_request", outcome="success" if authed else "failure",
                    method=method, path=raw_path, user_agent=ua,
                )
                if authed:
                    resp = self._http_response(200, "OK", self._render("status.html"))
                else:
                    resp = self._http_response(302, "Found", b"", extra_headers=["Location: /"])
            elif method == "GET" and path == "/snapshot.jpg":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="read" if authed else "http_request",
                    outcome="success" if authed else "failure",
                    method=method, path=raw_path, user_agent=ua,
                )
                if authed:
                    resp = self._http_response(200, "OK", MINIMAL_JPEG, content_type="image/jpeg")
                else:
                    resp = self._http_response(401, "Unauthorized", b"Authentication required", content_type="text/plain")
            elif method == "GET" and path == "/logout":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="http_request", outcome="success",
                    method=method, path=raw_path, user_agent=ua,
                )
                resp = self._http_response(
                    302, "Found", b"",
                    extra_headers=["Set-Cookie: CAM_SID=deleted; Path=/; Max-Age=0", "Location: /"],
                )
            else:
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
                    transport="tcp", protocol="http", connection_id=conn_id,
                    event_type="http_request", outcome="failure",
                    method=method, path=raw_path, user_agent=ua,
                )
                resp = self._http_response(404, "Not Found", b"Not Found", content_type="text/plain")
            writer.write(resp)
            await writer.drain()
        except Exception:
            try:
                writer.write(self._http_response(400, "Bad Request", b"Bad Request", content_type="text/plain"))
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

    async def _handle_rtsp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        conn_id = f"rtsp-{uuid.uuid4().hex[:12]}"
        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
            transport="tcp", protocol="rtsp", connection_id=conn_id,
            event_type="connect", outcome="success",
        )
        try:
            data = await asyncio.wait_for(reader.read(self.max_header_bytes), timeout=self.timeout_s)
            if not data:
                return
            text = data.decode("latin-1", errors="replace")
            lines = text.split("\r\n")
            req_parts = lines[0].split(" ")
            verb = req_parts[0].upper() if req_parts else "UNKNOWN"
            uri = req_parts[1] if len(req_parts) > 1 else "*"
            cseq = "1"
            ua = None
            for line in lines[1:]:
                if line.lower().startswith("cseq:"):
                    cseq = line.split(":", 1)[1].strip()[:16]
                elif line.lower().startswith("user-agent:"):
                    ua = line.split(":", 1)[1].strip()
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
                transport="tcp", protocol="rtsp", connection_id=conn_id,
                event_type="read", outcome="success" if verb in ("OPTIONS", "DESCRIBE") else "failure",
                method=verb, path=uri, user_agent=ua,
            )
            server_hdr = f"{self.settings.get('model', 'KV-240HD')}-RTSP/1.0"
            if verb == "OPTIONS":
                body = ""
                hdrs = [
                    "RTSP/1.0 200 OK",
                    f"CSeq: {cseq}",
                    f"Server: {server_hdr}",
                    "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN",
                ]
            elif verb == "DESCRIBE":
                sdp = (
                    "v=0\r\n"
                    f"o=- 0 0 IN IP4 {self.logger.device_ip}\r\n"
                    f"s={self.settings.get('vendor', 'Kestrel')} {self.settings.get('model', 'KV-240HD')}\r\n"
                    "m=video 0 RTP/AVP 96\r\n"
                    "a=rtpmap:96 H264/90000\r\n"
                )
                hdrs = [
                    "RTSP/1.0 200 OK",
                    f"CSeq: {cseq}",
                    f"Server: {server_hdr}",
                    "Content-Type: application/sdp",
                    f"Content-Length: {len(sdp)}",
                ]
                body = sdp
            else:
                body = ""
                hdrs = ["RTSP/1.0 401 Unauthorized", f"CSeq: {cseq}", f"Server: {server_hdr}"]
            writer.write(("\r\n".join(hdrs) + "\r\n\r\n" + body).encode("ascii"))
            await writer.drain()
        except Exception:
            pass
        finally:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
                transport="tcp", protocol="rtsp", connection_id=conn_id,
                event_type="disconnect", outcome="unknown",
            )
            self.limiter.release(src_ip)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self, host: str = "0.0.0.0") -> None:
        self._http_server = await asyncio.start_server(self._handle_http, host, self.http_port_target)
        self._rtsp_server = await asyncio.start_server(self._handle_rtsp, host, self.rtsp_port_target)
        self.http_port = int(self._http_server.sockets[0].getsockname()[1])
        self.rtsp_port = int(self._rtsp_server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        for srv in (self._http_server, self._rtsp_server):
            if srv is not None:
                srv.close()
                await srv.wait_closed()


async def run_forever() -> None:
    settings = load_settings()
    logger = EventLogger(
        log_path=Path(os.environ.get("TRAPSIG_LOG_FILE", DEFAULT_LOG_PATH)),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "pi"),
        device_id=str(settings.get("id", "ip-camera")),
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    device = CameraDevice(settings, logger)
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
