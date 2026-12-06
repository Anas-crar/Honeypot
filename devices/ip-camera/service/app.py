"""Bounded HTTP and RTSP service for the ip-camera device."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import io
import json
import os
import re
import secrets
import signal
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from PIL import Image, ImageDraw

DEVICE_DIR = Path(__file__).resolve().parent.parent
for _cand in (DEVICE_DIR, DEVICE_DIR.parent):
    if (_cand / "_shared").is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))
        break

from _shared.action_policy import ActionPolicyStore  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")
WEB_DIR = DEVICE_DIR / "web"

ALLOWED_RESOLUTIONS = ("1920x1080", "1280x720", "640x480")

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


def sanitize_form_value(value: str, fallback: str, max_len: int = 64) -> str:
    """Clean untrusted attacker input before storing it in per-IP fake state."""
    cleaned = (sanitize_text(value.strip(), max_len) or "").strip()
    return cleaned if cleaned else fallback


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


@dataclass
class AttackerCameraState:
    """Fake mutable camera configuration scoped to a single source IP."""

    device_name: str
    osd_label: str
    resolution: str
    bitrate_kbps: int
    hostname: str
    ntp_server: str
    web_password: str | None = None
    boot_monotonic: float = field(default_factory=time.monotonic)
    reboot_until: float = 0.0
    last_seen: float = field(default_factory=time.monotonic)


class AttackerStateStore:
    """Size-limited, TTL-expiring per-IP state table."""

    def __init__(self, ttl_s: float = 3600.0, max_ips: int = 256) -> None:
        self.ttl_s = max(1.0, float(ttl_s))
        self.max_ips = max(1, int(max_ips))
        self._states: dict[str, AttackerCameraState] = {}
        self._baseline_sig: tuple[str, ...] | None = None

    def _evict(self, now: float) -> None:
        expired = [ip for ip, st in self._states.items() if now - st.last_seen > self.ttl_s]
        for ip in expired:
            self._states.pop(ip, None)
        while len(self._states) >= self.max_ips:
            oldest = min(self._states.items(), key=lambda item: item[1].last_seen)[0]
            self._states.pop(oldest, None)

    def sync_defaults(self, settings: dict[str, Any]) -> None:
        """Reset stored per-IP hostname/password overrides only if central pushed new settings."""
        cam = settings.get("camera", {})
        creds = settings.get("credentials", {})
        sig = (
            str(settings.get("hostname", "")),
            str(settings.get("serial", "")),
            str(creds.get("username", "")),
            str(creds.get("password", "")),
            str(cam.get("device_name", "")),
        )
        if self._baseline_sig is not None and sig != self._baseline_sig:
            for st in self._states.values():
                st.hostname = str(settings.get("hostname", st.hostname))
                st.web_password = None
        self._baseline_sig = sig

    def get(self, src_ip: str, settings: dict[str, Any], default_boot: float) -> AttackerCameraState:
        now = time.monotonic()
        self.sync_defaults(settings)
        existing = self._states.get(src_ip)
        if existing is not None and (now - existing.last_seen) <= self.ttl_s:
            existing.last_seen = now
            return existing
        self._evict(now)
        cam = settings.get("camera", {})
        state = AttackerCameraState(
            device_name=str(cam.get("device_name", "Gate Cam 01")),
            osd_label=str(cam.get("osd_label", "ENTRY GATE")),
            resolution=str(cam.get("resolution", "1920x1080")),
            bitrate_kbps=int(cam.get("bitrate_kbps", 2048)),
            hostname=str(settings.get("hostname", "kv240-cam")),
            ntp_server=str(cam.get("ntp_server", "time.kestrel.local")),
            boot_monotonic=default_boot,
            last_seen=now,
        )
        self._states[src_ip] = state
        return state

    def clear(self) -> None:
        self._states.clear()


def render_snapshot_jpeg(
    settings: dict[str, Any],
    state: AttackerCameraState,
    device_ip: str,
) -> bytes:
    """Generate a live timestamped CCTV-style JPEG snapshot without external image files."""
    width, height = 640, 360
    img = Image.new("RGB", (width, height), (14, 19, 25))
    draw = ImageDraw.Draw(img)

    # Simulated night courtyard backdrop (subtle horizon, pavement grid, gate posts).
    draw.rectangle([(0, 0), (width, 190)], fill=(18, 25, 34))
    draw.rectangle([(0, 190), (width, height)], fill=(23, 29, 36))
    for x in range(0, width, 64):
        draw.line([(x, 190), (x + (x - width // 2) // 2, height)], fill=(31, 39, 48), width=1)
    for y in (225, 270, 320):
        draw.line([(0, y), (width, y)], fill=(30, 38, 47), width=1)
    draw.rectangle([(180, 110), (196, 200)], fill=(45, 56, 68))
    draw.rectangle([(444, 110), (460, 200)], fill=(45, 56, 68))
    for offset in range(196, 444, 22):
        draw.line([(offset, 128), (offset, 196)], fill=(54, 66, 80), width=2)
    draw.line([(196, 134), (444, 134)], fill=(65, 79, 94), width=3)
    draw.line([(196, 186), (444, 186)], fill=(65, 79, 94), width=3)

    # Subtle pulsing IR indicator dot driven by current tenths of a second.
    now = datetime.now(timezone.utc)
    pulse = (now.microsecond // 250000) % 2 == 0
    draw.ellipse([(width - 28, 12), (width - 14, 26)], fill=(220, 48, 48) if pulse else (110, 32, 32))

    # Translucent-look solid OSD top and bottom bars.
    draw.rectangle([(0, 0), (width, 34)], fill=(10, 14, 18))
    draw.rectangle([(0, height - 30), (width, height)], fill=(10, 14, 18))

    ts = now.strftime("%Y-%m-%d %H:%M:%S.") + f"{now.microsecond // 100000:d} UTC"
    cam = settings.get("camera", {})
    fps = int(cam.get("fps", 25))
    vendor = sanitize_text(str(settings.get("vendor", "Kestrel Vision")), 32) or "Kestrel Vision"
    model = sanitize_text(str(settings.get("model", "KV-240HD")), 32) or "KV-240HD"
    osd = sanitize_text(state.osd_label, 32) or "CAM-01"
    name = sanitize_text(state.device_name, 32) or "Camera"

    draw.text((12, 11), f"{osd}  |  {name}", fill=(226, 232, 240))
    draw.text((width - 215, 11), ts, fill=(148, 197, 255))
    draw.text((12, height - 21), f"{vendor} {model}  ({device_ip})", fill=(148, 163, 184))
    draw.text((width - 175, height - 21), f"{state.resolution} @ {fps}fps", fill=(148, 163, 184))

    out = io.BytesIO()
    img.save(out, format="JPEG", quality=82)
    return out.getvalue()


def parse_multipart_upload(content_type: str, body: bytes) -> tuple[str, int, str]:
    """Extract filename, byte size and SHA-256 from a bounded multipart upload and discard bytes."""
    match = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type, flags=re.IGNORECASE)
    if not match:
        raise ValueError("missing multipart boundary")
    boundary_str = (match.group(1) or match.group(2) or "").strip()
    if not boundary_str or len(boundary_str) > 128:
        raise ValueError("invalid multipart boundary")
    delimiter = ("--" + boundary_str).encode("latin-1")
    for part in body.split(delimiter)[1:]:
        if part.startswith(b"--"):
            break
        trimmed = part.lstrip(b"\r\n")
        if b"\r\n\r\n" not in trimmed:
            continue
        hdr_blob, payload = trimmed.split(b"\r\n\r\n", 1)
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        hdr_text = hdr_blob.decode("latin-1", errors="replace")
        fn_match = re.search(r'filename="([^"]*)"', hdr_text)
        if fn_match:
            raw_name = Path(fn_match.group(1)).name
            safe_name = sanitize_text(raw_name, 128) or "firmware.bin"
            digest = hashlib.sha256(payload).hexdigest()
            return safe_name, len(payload), digest
    raise ValueError("no uploaded file field")


def format_uptime(seconds: float) -> str:
    """Format uptime cleanly as `Xd Xh Xm Xs`."""
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}h {minutes:02d}m {secs:02d}s"
    return f"{hours:02d}h {minutes:02d}m {secs:02d}s"


class CameraDevice:
    """Async HTTP + RTSP server backed solely by device settings."""

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        rtsp_port_override: int | None = None,
        settings_path: Path | None = None,
        action_policy: ActionPolicyStore | None = None,
    ) -> None:
        self.settings_path = settings_path
        self._settings_mtime: float = -1.0
        if settings is None:
            settings = load_settings(settings_path)
        self.settings = settings
        self._record_settings_mtime()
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
        self.max_body_bytes = int(limits.get("max_body_bytes", 16384))
        self.timeout_s = float(limits.get("connection_timeout_s", 10))
        self.reboot_duration_s = float(limits.get("reboot_duration_s", 8))
        self.limiter = ConnectionLimiter(int(limits.get("max_conns_per_ip", 20)))
        self.states = AttackerStateStore(
            ttl_s=float(limits.get("state_ttl_s", 3600)),
            max_ips=int(limits.get("max_tracked_ips", 256)),
        )
        self._boot_monotonic = time.monotonic()
        self._sessions: dict[str, tuple[str, float]] = {}
        self.policy = action_policy or ActionPolicyStore()
        self._http_server: asyncio.AbstractServer | None = None
        self._rtsp_server: asyncio.AbstractServer | None = None
        self.http_port: int = self.http_port_target
        self.rtsp_port: int = self.rtsp_port_target

    def _record_settings_mtime(self) -> None:
        if self.settings_path and self.settings_path.exists():
            try:
                self._settings_mtime = self.settings_path.stat().st_mtime
            except OSError:
                pass

    def _refresh_settings(self) -> dict[str, Any]:
        """Hot-reload settings file if Central or Sensor updated it on disk."""
        if self.settings_path and self.settings_path.exists():
            try:
                mtime = self.settings_path.stat().st_mtime
                if mtime != self._settings_mtime:
                    self.settings = load_settings(self.settings_path)
                    self._settings_mtime = mtime
                    self._sessions.clear()
            except Exception:
                pass
        return self.settings

    def _device_mac(self) -> str:
        raw = str(self.settings.get("device_mac") or os.environ.get("TRAPSIG_DEVICE_MAC", "")).strip()
        return raw if raw else "02:4a:9c:1e:40:12"

    def _effective_credentials(self, state: AttackerCameraState | None = None) -> tuple[str, str]:
        creds = self._refresh_settings().get("credentials", {})
        user = str(creds.get("username", ""))
        pwd = str(creds.get("password", ""))
        if state is not None and state.web_password is not None:
            pwd = state.web_password
        return user, pwd

    def _render(
        self,
        filename: str,
        state: AttackerCameraState | None = None,
        extra: dict[str, str] | None = None,
    ) -> bytes:
        settings = self._refresh_settings()
        cam = settings.get("camera", {})
        res = state.resolution if state else str(cam.get("resolution", "1920x1080"))
        boot = state.boot_monotonic if state else self._boot_monotonic
        tpl = (self.web_dir / filename).read_text(encoding="utf-8")
        values = {
            "VENDOR": html.escape(str(settings.get("vendor", "")), quote=True),
            "MODEL": html.escape(str(settings.get("model", "")), quote=True),
            "FIRMWARE": html.escape(str(settings.get("firmware", "")), quote=True),
            "SERIAL": html.escape(str(settings.get("serial", "")), quote=True),
            "HOSTNAME": html.escape(state.hostname if state else str(settings.get("hostname", "")), quote=True),
            "DEVICE_IP": html.escape(self.logger.device_ip, quote=True),
            "DEVICE_MAC": html.escape(self._device_mac(), quote=True),
            "DEVICE_NAME": html.escape(state.device_name if state else str(cam.get("device_name", "")), quote=True),
            "OSD_LABEL": html.escape(state.osd_label if state else str(cam.get("osd_label", "")), quote=True),
            "RESOLUTION": html.escape(res, quote=True),
            "RES_1080": "selected" if res == "1920x1080" else "",
            "RES_720": "selected" if res == "1280x720" else "",
            "RES_480": "selected" if res == "640x480" else "",
            "FPS": html.escape(str(cam.get("fps", 25)), quote=True),
            "BITRATE_KBPS": html.escape(str(state.bitrate_kbps if state else cam.get("bitrate_kbps", 2048)), quote=True),
            "NTP_SERVER": html.escape(state.ntp_server if state else str(cam.get("ntp_server", "")), quote=True),
            "UPTIME": html.escape(format_uptime(time.monotonic() - boot), quote=True),
            "NOTICE_BLOCK": "",
            "ERROR_BLOCK": "",
        }
        if extra:
            values.update(extra)
        for k, v in values.items():
            tpl = tpl.replace("{{" + k + "}}", v)
        return tpl.encode("utf-8")

    def _error_page(self, code: int, title: str, message: str, extra_headers: list[str] | None = None) -> bytes:
        body = self._render(
            "error.html",
            extra={
                "STATUS_CODE": str(code),
                "STATUS_TITLE": html.escape(title, quote=True),
                "MESSAGE": html.escape(message, quote=True),
            },
        )
        return self._http_response(code, title, body, extra_headers=extra_headers)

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
        raw_cl = headers.get("content-length", "0").strip() or "0"
        if not raw_cl.isdigit():
            raise ValueError("invalid content-length")
        content_len = int(raw_cl)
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

    def _emit_http(
        self,
        src_ip: str,
        src_port: int,
        conn_id: str,
        event_type: str,
        outcome: str,
        method: str,
        raw_path: str,
        ua: str | None,
        **extra: str | None,
    ) -> None:
        self.logger.emit(
            src_ip=src_ip,
            src_port=src_port,
            dst_port=self.http_port,
            transport="tcp",
            protocol="http",
            connection_id=conn_id,
            event_type=event_type,
            outcome=outcome,
            method=method,
            path=raw_path,
            user_agent=ua,
            **extra,
        )

    def _dispatch_http(
        self,
        src_ip: str,
        src_port: int,
        conn_id: str,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> bytes:
        settings = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, settings, self._boot_monotonic)
        path = urllib.parse.urlsplit(raw_path).path or "/"
        ua = headers.get("user-agent")
        now = time.monotonic()

        if now < state.reboot_until:
            self._emit_http(src_ip, src_port, conn_id, "http_request", "failure", method, raw_path, ua)
            wait_left = max(1, int(state.reboot_until - now))
            return self._error_page(
                503,
                "Service Unavailable",
                "Camera is restarting. Web interface will resume shortly.",
                extra_headers=[f"Retry-After: {wait_left}"],
            )

        authed = self._valid_session(headers.get("cookie", ""), src_ip)
        blocked = self.policy.check_http_policy(
            src_ip, method, path, authed=authed,
            emit_fn=lambda ev, out, **ex: self._emit_http(src_ip, src_port, conn_id, ev, out, method, raw_path, ua, **ex),
            error_fn=self._error_page,
        )
        if blocked is not None:
            return blocked

        if method == "GET" and path in ("/", "/login"):
            self._emit_http(src_ip, src_port, conn_id, "http_request", "success", method, raw_path, ua)
            if authed and path == "/":
                return self._http_response(200, "OK", self._render("status.html", state))
            return self._http_response(200, "OK", self._render("login.html", state))

        if method == "POST" and path == "/login":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            username = (form.get("username") or [""])[0]
            password = (form.get("password") or [""])[0]
            expected_user, expected_pwd = self._effective_credentials(state)
            ok = hmac.compare_digest(username, expected_user) and hmac.compare_digest(password, expected_pwd)
            self._emit_http(
                src_ip, src_port, conn_id, "auth_attempt", "success" if ok else "failure",
                method, raw_path, ua, username=username, password=password,
            )
            if ok:
                sid = self._create_session(src_ip)
                return self._http_response(
                    302, "Found", b"",
                    extra_headers=[f"Set-Cookie: CAM_SID={sid}; Path=/; HttpOnly", "Location: /status"],
                )
            notice = '<div class="err">Invalid username or password.</div>'
            return self._http_response(401, "Unauthorized", self._render("login.html", state, {"NOTICE_BLOCK": notice}))

        if method == "GET" and path == "/logout":
            self._emit_http(src_ip, src_port, conn_id, "http_request", "success", method, raw_path, ua)
            return self._http_response(
                302, "Found", b"",
                extra_headers=["Set-Cookie: CAM_SID=deleted; Path=/; Max-Age=0", "Location: /"],
            )

        if not authed:
            self._emit_http(src_ip, src_port, conn_id, "http_request", "failure", method, raw_path, ua)
            if path == "/snapshot.jpg":
                return self._error_page(401, "Unauthorized", "Authentication required to view snapshot.")
            return self._http_response(302, "Found", b"", extra_headers=["Location: /"])

        return self._dispatch_authed_http(src_ip, src_port, conn_id, method, raw_path, path, headers, body, state)

    def _dispatch_authed_http(
        self,
        src_ip: str,
        src_port: int,
        conn_id: str,
        method: str,
        raw_path: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        state: AttackerCameraState,
    ) -> bytes:
        ua = headers.get("user-agent")
        settings = self._refresh_settings()

        if method == "GET" and path == "/status":
            self._emit_http(src_ip, src_port, conn_id, "http_request", "success", method, raw_path, ua)
            return self._http_response(200, "OK", self._render("status.html", state))

        if method == "GET" and path == "/snapshot.jpg":
            self._emit_http(src_ip, src_port, conn_id, "read", "success", method, raw_path, ua)
            frame = render_snapshot_jpeg(settings, state, self.logger.device_ip)
            return self._http_response(
                200, "OK", frame, content_type="image/jpeg",
                extra_headers=["Cache-Control: no-store, max-age=0"],
            )

        if method == "GET" and path == "/settings":
            self._emit_http(src_ip, src_port, conn_id, "http_request", "success", method, raw_path, ua)
            return self._http_response(200, "OK", self._render("settings.html", state))

        if method == "POST" and path == "/settings":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            state.device_name = sanitize_form_value((form.get("device_name") or [""])[0], state.device_name, 40)
            state.osd_label = sanitize_form_value((form.get("osd_label") or [""])[0], state.osd_label, 32)
            req_res = (form.get("resolution") or [""])[0].strip()
            if req_res in ALLOWED_RESOLUTIONS:
                state.resolution = req_res
            raw_br = (form.get("bitrate_kbps") or [""])[0].strip()
            if raw_br.isdigit():
                state.bitrate_kbps = max(256, min(8192, int(raw_br)))
            new_pw = (form.get("new_password") or [""])[0]
            if new_pw:
                state.web_password = sanitize_text(new_pw, 64) or ""
            details = f"device_name={state.device_name};osd={state.osd_label};res={state.resolution};bitrate={state.bitrate_kbps}"
            if new_pw:
                details += ";password_changed=true"
            self._emit_http(
                src_ip, src_port, conn_id, "write", "success", method, raw_path, ua, details=details,
            )
            notice = '<div class="ok">Camera settings saved.</div>'
            return self._http_response(200, "OK", self._render("settings.html", state, {"NOTICE_BLOCK": notice}))

        if method == "GET" and path == "/network":
            self._emit_http(src_ip, src_port, conn_id, "http_request", "success", method, raw_path, ua)
            return self._http_response(200, "OK", self._render("network.html", state))

        if method == "POST" and path == "/network":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            state.hostname = sanitize_form_value((form.get("hostname") or [""])[0], state.hostname, 63)
            state.ntp_server = sanitize_form_value((form.get("ntp_server") or [""])[0], state.ntp_server, 128)
            details = f"hostname={state.hostname};ntp_server={state.ntp_server}"
            self._emit_http(
                src_ip, src_port, conn_id, "write", "success", method, raw_path, ua, details=details,
            )
            notice = '<div class="ok">Network configuration applied.</div>'
            return self._http_response(200, "OK", self._render("network.html", state, {"NOTICE_BLOCK": notice}))

        if method == "GET" and path == "/system":
            self._emit_http(src_ip, src_port, conn_id, "http_request", "success", method, raw_path, ua)
            return self._http_response(200, "OK", self._render("system.html", state))

        if method == "POST" and path == "/system/upload":
            ct = headers.get("content-type", "")
            try:
                filename, size, digest = parse_multipart_upload(ct, body)
                details = f"filename={filename};size={size};sha256={digest}"
                self._emit_http(
                    src_ip, src_port, conn_id, "upload_attempt", "success", method, raw_path, ua, details=details,
                )
                notice = (
                    f'<div class="ok">Firmware image {html.escape(filename)} uploaded '
                    f'({size} bytes, SHA-256: {digest[:16]}...). Checksum queued.</div>'
                )
                return self._http_response(200, "OK", self._render("system.html", state, {"NOTICE_BLOCK": notice}))
            except ValueError as exc:
                self._emit_http(
                    src_ip, src_port, conn_id, "upload_attempt", "failure", method, raw_path, ua, details=str(exc),
                )
                return self._error_page(400, "Bad Request", "Invalid firmware upload package.")

        if method == "POST" and path == "/system/reboot":
            now = time.monotonic()
            state.reboot_until = now + self.reboot_duration_s
            state.boot_monotonic = state.reboot_until
            self._emit_http(
                src_ip, src_port, conn_id, "command", "success", method, raw_path, ua,
                command="reboot", details=f"duration_s={int(self.reboot_duration_s)}",
            )
            return self._error_page(
                503,
                "Service Unavailable",
                f"Reboot initiated. Camera will be offline for ~{int(self.reboot_duration_s)}s.",
                extra_headers=[f"Retry-After: {max(1, int(self.reboot_duration_s))}"],
            )

        self._emit_http(src_ip, src_port, conn_id, "http_request", "failure", method, raw_path, ua)
        return self._error_page(404, "Not Found", "The requested resource does not exist.")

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
            await self.policy.maybe_tarpit(src_ip)
            resp = self._dispatch_http(src_ip, src_port, conn_id, method, raw_path, headers, body)
            writer.write(resp)
            await writer.drain()
        except Exception:
            try:
                writer.write(self._error_page(400, "Bad Request", "Malformed HTTP request."))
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

    @staticmethod
    def _parse_basic_auth(auth_header: str) -> tuple[str, str] | None:
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "basic":
            return None
        try:
            decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8", errors="replace")
        except Exception:
            return None
        user, sep, pwd = decoded.partition(":")
        return (user, pwd) if sep else None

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
            buf = bytearray()
            for _ in range(16):
                while b"\r\n\r\n" not in buf:
                    chunk = await asyncio.wait_for(reader.read(1024), timeout=self.timeout_s)
                    if not chunk:
                        return
                    buf.extend(chunk)
                    if len(buf) > self.max_header_bytes:
                        return
                raw_msg, _, rest = bytes(buf).partition(b"\r\n\r\n")
                buf = bytearray(rest)
                settings = self._refresh_settings()
                self.policy.sync_reset(self.states, self._sessions.clear)
                state = self.states.get(src_ip, settings, self._boot_monotonic)
                act = await self.policy.maybe_tarpit(src_ip)
                server_hdr = f"{settings.get('model', 'KV-240HD')}-RTSP/1.0"
                lines = raw_msg.decode("latin-1", errors="replace").split("\r\n")
                req_parts = lines[0].split(" ")
                verb = req_parts[0].upper() if req_parts else "UNKNOWN"
                uri = req_parts[1] if len(req_parts) > 1 else "*"
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                cseq = sanitize_text(headers.get("cseq", "1"), 16) or "1"
                ua = headers.get("user-agent")

                if time.monotonic() < state.reboot_until or act == "quarantine":
                    self.logger.emit(
                        src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
                        transport="tcp", protocol="rtsp", connection_id=conn_id,
                        event_type="read", outcome="failure", method=verb, path=uri, user_agent=ua,
                    )
                    hdrs = ["RTSP/1.0 503 Service Unavailable", f"CSeq: {cseq}", f"Server: {server_hdr}", "Connection: close"]
                    writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii"))
                    await writer.drain()
                    return

                body = ""
                if verb == "OPTIONS":
                    self.logger.emit(
                        src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
                        transport="tcp", protocol="rtsp", connection_id=conn_id,
                        event_type="read", outcome="success", method=verb, path=uri, user_agent=ua,
                    )
                    hdrs = [
                        "RTSP/1.0 200 OK", f"CSeq: {cseq}", f"Server: {server_hdr}",
                        "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN",
                    ]
                elif verb == "TEARDOWN":
                    self.logger.emit(
                        src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
                        transport="tcp", protocol="rtsp", connection_id=conn_id,
                        event_type="read", outcome="success", method=verb, path=uri, user_agent=ua,
                    )
                    hdrs = ["RTSP/1.0 200 OK", f"CSeq: {cseq}", f"Server: {server_hdr}", "Connection: close"]
                    writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii"))
                    await writer.drain()
                    return
                elif verb in ("DESCRIBE", "SETUP", "PLAY"):
                    parsed = self._parse_basic_auth(headers.get("authorization", ""))
                    expected_user, expected_pwd = self._effective_credentials(state)
                    if parsed is not None:
                        user, pwd = parsed
                        ok = (act != "deny_auth") and hmac.compare_digest(user, expected_user) and hmac.compare_digest(pwd, expected_pwd)
                        self.logger.emit(
                            src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
                            transport="tcp", protocol="rtsp", connection_id=conn_id,
                            event_type="auth_attempt", outcome="success" if ok else "failure",
                            username=user, password=pwd, method=verb, path=uri, user_agent=ua,
                            details="policy=deny_auth" if act == "deny_auth" else None,
                        )
                    else:
                        ok = False
                        self.logger.emit(
                            src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
                            transport="tcp", protocol="rtsp", connection_id=conn_id,
                            event_type="read", outcome="failure", method=verb, path=uri, user_agent=ua,
                        )
                    if not ok:
                        model = sanitize_text(str(settings.get("model", "KV-240HD")), 32) or "KV-240HD"
                        hdrs = [
                            "RTSP/1.0 401 Unauthorized", f"CSeq: {cseq}", f"Server: {server_hdr}",
                            f'WWW-Authenticate: Basic realm="{model}"',
                        ]
                    elif verb == "DESCRIBE":
                        sdp = (
                            "v=0\r\n"
                            f"o=- 0 0 IN IP4 {self.logger.device_ip}\r\n"
                            f"s={settings.get('vendor', 'Kestrel Vision')} {settings.get('model', 'KV-240HD')}\r\n"
                            "t=0 0\r\n"
                            "m=video 0 RTP/AVP 96\r\n"
                            "a=rtpmap:96 H264/90000\r\n"
                            "a=control:track1\r\n"
                        )
                        hdrs = [
                            "RTSP/1.0 200 OK", f"CSeq: {cseq}", f"Server: {server_hdr}",
                            "Content-Type: application/sdp", f"Content-Length: {len(sdp)}",
                        ]
                        body = sdp
                    else:
                        hdrs = ["RTSP/1.0 200 OK", f"CSeq: {cseq}", f"Server: {server_hdr}", "Session: 41928374"]
                else:
                    self.logger.emit(
                        src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port,
                        transport="tcp", protocol="rtsp", connection_id=conn_id,
                        event_type="read", outcome="failure", method=verb, path=uri, user_agent=ua,
                    )
                    hdrs = ["RTSP/1.0 405 Method Not Allowed", f"CSeq: {cseq}", f"Server: {server_hdr}"]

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
    settings_path = Path(os.environ.get("TRAPSIG_SETTINGS_FILE", DEFAULT_SETTINGS_PATH))
    settings = load_settings(settings_path)
    logger = EventLogger(
        log_path=Path(os.environ.get("TRAPSIG_LOG_FILE", DEFAULT_LOG_PATH)),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "pi"),
        device_id=str(settings.get("id", "ip-camera")),
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    device = CameraDevice(settings, logger, settings_path=settings_path)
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
