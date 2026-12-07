"""Common Schema v1.0 logging, input/connection limits, per-IP state, and bounded HTTP helpers."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import json
import os
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Generic, TypeVar

import yaml

FIELD_CAPS = {
    "username": 128,
    "password": 128,
    "command": 512,
    "method": 16,
    "path": 512,
    "user_agent": 256,
    "details": 1024,
}

VALID_OUTCOMES = frozenset({"success", "failure", "unknown"})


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


def load_settings(default_path: Path, path: Path | None = None) -> dict[str, Any]:
    """Load effective device settings from YAML."""
    target = path or Path(os.environ.get("TRAPSIG_SETTINGS_FILE", default_path))
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Device settings must be a mapping")
    return data


def service_port(settings: dict[str, Any], name: str, fallback: int) -> int:
    """Read a service port from settings without hard-coding elsewhere."""
    for svc in settings.get("services", []):
        if svc.get("name") == name:
            return int(svc["port"])
    return fallback


def format_uptime(seconds: float) -> str:
    """Format elapsed seconds cleanly as `Xd Xh Xm Xs` or `Xh Xm Xs`."""
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}h {minutes:02d}m {secs:02d}s"
    return f"{hours:02d}h {minutes:02d}m {secs:02d}s"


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
        event_time: str | None = None,
        **optional: str | None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "schema_version": "1.0",
            "event_id": str(uuid.uuid4()),
            "event_time": event_time or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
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
            "outcome": outcome if outcome in VALID_OUTCOMES else "unknown",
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


class UdpRateLimiter:
    """Cap UDP reply rate per source IP and enforce maximum reply payload size."""

    def __init__(self, max_pps_per_ip: int = 15, max_reply_bytes: int = 1024, max_ips: int = 512) -> None:
        self.max_pps_per_ip = max(1, int(max_pps_per_ip))
        self.max_reply_bytes = max(64, int(max_reply_bytes))
        self.max_ips = max(16, int(max_ips))
        self._windows: dict[str, list[float]] = {}

    def allow(self, ip: str, now: float | None = None) -> bool:
        ts = now if now is not None else time.monotonic()
        if ip not in self._windows and len(self._windows) >= self.max_ips:
            oldest = min(self._windows.items(), key=lambda item: item[1][-1] if item[1] else 0.0)[0]
            self._windows.pop(oldest, None)
        recent = [t for t in self._windows.get(ip, []) if (ts - t) < 1.0]
        if len(recent) >= self.max_pps_per_ip:
            self._windows[ip] = recent
            return False
        recent.append(ts)
        self._windows[ip] = recent
        return True

    def cap_reply(self, payload: bytes) -> bytes:
        return payload[: self.max_reply_bytes]


@dataclass
class BaseAttackerState:
    """Base fields common to per-IP isolated simulated device state."""

    last_seen: float = field(default_factory=time.monotonic)
    boot_monotonic: float = field(default_factory=time.monotonic)
    reboot_until: float = 0.0


TState = TypeVar("TState", bound=BaseAttackerState)


class TTLStateStore(Generic[TState]):
    """Size-limited, TTL-expiring per-IP state store."""

    def __init__(
        self,
        factory: Callable[[dict[str, Any], float], TState],
        ttl_s: float = 3600.0,
        max_ips: int = 256,
        sync_fn: Callable[[TState, dict[str, Any]], None] | None = None,
    ) -> None:
        self.factory = factory
        self.ttl_s = max(1.0, float(ttl_s))
        self.max_ips = max(1, int(max_ips))
        self.sync_fn = sync_fn
        self._states: dict[str, TState] = {}
        self._last_sig: str | None = None

    def get(self, src_ip: str, settings: dict[str, Any], default_boot: float) -> TState:
        now = time.monotonic()
        sig = json.dumps(
            {
                "h": settings.get("hostname"),
                "s": settings.get("serial"),
                "c": settings.get("credentials"),
            },
            sort_keys=True,
        )
        if self._last_sig is not None and sig != self._last_sig and self.sync_fn is not None:
            for st in self._states.values():
                self.sync_fn(st, settings)
        self._last_sig = sig

        expired = [ip for ip, st in self._states.items() if (now - st.last_seen) > self.ttl_s]
        for ip in expired:
            self._states.pop(ip, None)

        existing = self._states.get(src_ip)
        if existing is not None:
            existing.last_seen = now
            return existing

        while len(self._states) >= self.max_ips:
            oldest = min(self._states.items(), key=lambda item: item[1].last_seen)[0]
            self._states.pop(oldest, None)

        st = self.factory(settings, default_boot)
        st.last_seen = now
        self._states[src_ip] = st
        return st

    def clear(self) -> None:
        self._states.clear()


async def read_http_request(
    reader: asyncio.StreamReader,
    max_header_bytes: int,
    max_body_bytes: int,
    timeout_s: float,
) -> tuple[str, str, dict[str, str], bytes] | None:
    """Read a bounded HTTP/1.x request without unbounded memory growth."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = await asyncio.wait_for(reader.read(1024), timeout=timeout_s)
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > max_header_bytes:
            raise ValueError("header too large")
    header_raw, rest = bytes(buf).split(b"\r\n\r\n", 1)
    lines = header_raw.decode("latin-1", errors="replace").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        raise ValueError("malformed request line")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    raw_cl = headers.get("content-length", "0").strip() or "0"
    if not raw_cl.isdigit():
        raise ValueError("invalid content-length")
    content_len = int(raw_cl)
    if content_len > max_body_bytes:
        raise ValueError("body too large")
    body = bytearray(rest)
    while len(body) < content_len:
        chunk = await asyncio.wait_for(reader.read(content_len - len(body)), timeout=timeout_s)
        if not chunk:
            break
        body.extend(chunk)
    return parts[0].upper(), parts[1], headers, bytes(body[:content_len])


def http_response(
    status: int,
    reason: str,
    body: bytes,
    content_type: str = "text/html; charset=utf-8",
    extra_headers: list[str] | None = None,
    server_header: str = "lighttpd/1.4.67",
) -> bytes:
    """Format an HTTP response with clean embedded server header."""
    hdrs = [
        f"HTTP/1.1 {status} {reason}",
        f"Server: {server_header}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if extra_headers:
        hdrs.extend(extra_headers)
    return ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body


def parse_basic_auth(auth_header: str) -> tuple[str, str] | None:
    """Decode `Authorization: Basic ...` safely without raising on malformed input."""
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(parts[1].strip(), validate=True).decode("utf-8", errors="replace")
    except Exception:
        return None
    user, sep, pwd = decoded.partition(":")
    return (user, pwd) if sep else None


def parse_multipart_upload(content_type: str, body: bytes) -> tuple[str, int, str]:
    """Extract sanitized filename, size, and SHA-256 in memory and discard payload."""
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
            safe_name = sanitize_text(raw_name, 128) or "upload.bin"
            return safe_name, len(payload), hashlib.sha256(payload).hexdigest()
    raise ValueError("no uploaded file field")


def render_html(tpl_path: Path, values: dict[str, str], raw_keys: set[str] | None = None) -> bytes:
    """Render an HTML template safely escaping interpolated values."""
    tpl = tpl_path.read_text(encoding="utf-8")
    raw = raw_keys or set()
    for key, val in values.items():
        safe_val = val if key in raw else html.escape(str(val), quote=True)
        tpl = tpl.replace("{{" + key + "}}", safe_val)
    return tpl.encode("utf-8")
