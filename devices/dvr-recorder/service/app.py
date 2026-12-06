"""Bounded HTTP + RTSP + Cowrie Telnet orchestrator for the dvr-recorder device."""

from __future__ import annotations

import asyncio
import hmac
import html
import io
import json
import os
import secrets
import signal
import subprocess
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw

DEVICE_DIR = Path(__file__).resolve().parent.parent
for _cand in (DEVICE_DIR, DEVICE_DIR.parent):
    if (_cand / "_shared").is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))
        break

from _shared.action_policy import ActionPolicyStore  # noqa: E402
from _shared.cowrie_bridge import (  # noqa: E402
    DEFAULT_RUNTIME_DIR,
    start_cowrie_process,
    tail_cowrie_json_file,
    write_cowrie_config,
)
from _shared.device_base import (  # noqa: E402
    BaseAttackerState,
    ConnectionLimiter,
    EventLogger,
    TTLStateStore,
    format_uptime,
    http_response,
    load_settings,
    parse_basic_auth,
    parse_multipart_upload,
    read_http_request,
    render_html,
    sanitize_form_value,
    sanitize_text,
    service_port,
)

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")
RECORDING_MODES = ("continuous", "motion", "schedule")


@dataclass
class DvrState(BaseAttackerState):
    hostname: str = "hv1608-nvr"
    retention_days: int = 30
    recording_mode: str = "continuous"
    ntp_server: str = "time.helios.local"
    web_password: str | None = None
    disk_status: str = "Healthy (2 x 4TB RAID1)"


def _state_factory(settings: dict[str, Any], boot: float) -> DvrState:
    dvr = settings.get("dvr", {})
    return DvrState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "hv1608-nvr")),
        retention_days=int(dvr.get("retention_days", 30)),
        recording_mode=str(dvr.get("recording_mode", "continuous")),
        ntp_server=str(dvr.get("ntp_server", "time.helios.local")),
    )


def _sync_state(state: DvrState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))
    state.web_password = None


def render_dvr_snapshot(settings: dict[str, Any], state: DvrState, device_ip: str, channel: int) -> bytes:
    """Render a live timestamped multi-channel NVR snapshot frame."""
    width, height = 640, 360
    img = Image.new("RGB", (width, height), (12, 16, 22))
    draw = ImageDraw.Draw(img)
    now = datetime.now(timezone.utc)

    # Draw 2x2 quad grid representing DVR feeds.
    quads = [(0, 32, 320, 180), (320, 32, 640, 180), (0, 180, 320, 328), (320, 180, 640, 328)]
    base_ch = ((max(1, channel) - 1) // 4) * 4 + 1
    for idx, (x0, y0, x1, y1) in enumerate(quads):
        ch_num = base_ch + idx
        fill = (19, 27, 36) if ch_num == channel else (15, 20, 27)
        draw.rectangle([(x0 + 2, y0 + 2), (x1 - 2, y1 - 2)], fill=fill, outline=(42, 54, 68), width=1)
        draw.line([(x0 + 16, y1 - 45), (x1 - 16, y1 - 45)], fill=(35, 46, 58), width=1)
        draw.text((x0 + 10, y0 + 10), f"CH {ch_num:02d}  [REC]", fill=(148, 197, 255) if ch_num == channel else (148, 163, 184))

    draw.rectangle([(0, 0), (width, 30)], fill=(9, 13, 18))
    draw.rectangle([(0, height - 30), (width, height)], fill=(9, 13, 18))
    ts = now.strftime("%Y-%m-%d %H:%M:%S.") + f"{now.microsecond // 100000:d} UTC"
    vendor = sanitize_text(str(settings.get("vendor", "Helios Security")), 32) or "Helios Security"
    model = sanitize_text(str(settings.get("model", "HV-1608N")), 32) or "HV-1608N"
    draw.text((12, 9), f"{vendor} {model}  |  CH {channel:02d}", fill=(226, 232, 240))
    draw.text((width - 210, 9), ts, fill=(74, 222, 128))
    draw.text((12, height - 21), f"{state.hostname} ({device_ip})  Mode: {state.recording_mode}", fill=(148, 163, 184))

    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    return buf.getvalue()


class DvrRecorderDevice:
    """Async HTTP + RTSP + Cowrie Telnet coordinator for dvr-recorder."""

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        rtsp_port_override: int | None = None,
        settings_path: Path | None = None,
        cowrie_runtime_dir: Path = DEFAULT_RUNTIME_DIR,
        action_policy: ActionPolicyStore | None = None,
    ) -> None:
        self.settings_path = settings_path
        self._settings_mtime = -1.0
        self.settings = settings if settings is not None else load_settings(DEFAULT_SETTINGS_PATH, settings_path)
        self._record_mtime()
        self.logger = logger
        self.web_dir = web_dir
        self.cowrie_runtime_dir = cowrie_runtime_dir
        self.http_port_target = http_port_override if http_port_override is not None else service_port(self.settings, "http", 80)
        self.rtsp_port_target = rtsp_port_override if rtsp_port_override is not None else service_port(self.settings, "rtsp", 554)
        self.telnet_port_target = service_port(self.settings, "telnet", 23)

        limits = self.settings.get("limits", {})
        self.max_header_bytes = int(limits.get("max_header_bytes", 4096))
        self.max_body_bytes = int(limits.get("max_body_bytes", 16384))
        self.timeout_s = float(limits.get("connection_timeout_s", 10))
        self.reboot_duration_s = float(limits.get("reboot_duration_s", 8))
        self.limiter = ConnectionLimiter(int(limits.get("max_conns_per_ip", 20)))
        self.states = TTLStateStore(
            factory=_state_factory,
            ttl_s=float(limits.get("state_ttl_s", 3600)),
            max_ips=int(limits.get("max_tracked_ips", 256)),
            sync_fn=_sync_state,
        )
        self._boot_monotonic = time.monotonic()
        self._sessions: dict[str, tuple[str, float]] = {}
        self.policy = action_policy or ActionPolicyStore()
        self._http_server: asyncio.AbstractServer | None = None
        self._rtsp_server: asyncio.AbstractServer | None = None
        self._cowrie_proc: subprocess.Popen[bytes] | None = None
        self._cowrie_tail_task: asyncio.Task[None] | None = None
        self._cowrie_json_path: Path | None = None
        self.http_port = self.http_port_target
        self.rtsp_port = self.rtsp_port_target

    def _record_mtime(self) -> None:
        if self.settings_path and self.settings_path.exists():
            try:
                self._settings_mtime = self.settings_path.stat().st_mtime
            except OSError:
                pass

    def _refresh_settings(self) -> dict[str, Any]:
        if self.settings_path and self.settings_path.exists():
            try:
                mtime = self.settings_path.stat().st_mtime
                if mtime != self._settings_mtime:
                    self.settings = load_settings(DEFAULT_SETTINGS_PATH, self.settings_path)
                    self._settings_mtime = mtime
                    self._sessions.clear()
                    self._configure_cowrie(restart=True)
            except Exception:
                pass
        return self.settings

    def _configure_cowrie(self, restart: bool = False) -> None:
        cfg_path, _, json_path = write_cowrie_config(
            self.settings, self.logger.device_ip, runtime_dir=self.cowrie_runtime_dir
        )
        self._cowrie_json_path = json_path
        if restart and self._cowrie_proc is not None:
            self._cowrie_proc.terminate()
            try:
                self._cowrie_proc.wait(timeout=3)
            except Exception:
                self._cowrie_proc.kill()
            self._cowrie_proc = start_cowrie_process(cfg_path)

    def _device_mac(self) -> str:
        raw = str(self.settings.get("device_mac") or os.environ.get("TRAPSIG_DEVICE_MAC", "")).strip()
        return raw if raw else "02:7b:11:32:c8:04"

    def _effective_credentials(self, state: DvrState | None = None) -> tuple[str, str]:
        creds = self._refresh_settings().get("credentials", {})
        user = str(creds.get("username", ""))
        pwd = str(creds.get("password", ""))
        if state is not None and state.web_password is not None:
            pwd = state.web_password
        return user, pwd

    def _render(self, filename: str, state: DvrState | None = None, extra: dict[str, str] | None = None) -> bytes:
        s = self._refresh_settings()
        dvr = s.get("dvr", {})
        mode = state.recording_mode if state else str(dvr.get("recording_mode", "continuous"))
        boot = state.boot_monotonic if state else self._boot_monotonic
        vals = {
            "VENDOR": str(s.get("vendor", "")),
            "MODEL": str(s.get("model", "")),
            "FIRMWARE": str(s.get("firmware", "")),
            "SERIAL": str(s.get("serial", "")),
            "HOSTNAME": state.hostname if state else str(s.get("hostname", "")),
            "DEVICE_IP": self.logger.device_ip,
            "DEVICE_MAC": self._device_mac(),
            "CHANNELS": str(dvr.get("channels", 16)),
            "STORAGE_TB": str(dvr.get("storage_tb", 8)),
            "RETENTION_DAYS": str(state.retention_days if state else dvr.get("retention_days", 30)),
            "MODE_CONTINUOUS": "selected" if mode == "continuous" else "",
            "MODE_MOTION": "selected" if mode == "motion" else "",
            "MODE_SCHEDULE": "selected" if mode == "schedule" else "",
            "DISK_STATUS": state.disk_status if state else "Healthy (2 x 4TB RAID1)",
            "NTP_SERVER": state.ntp_server if state else str(dvr.get("ntp_server", "")),
            "UPTIME": format_uptime(time.monotonic() - boot),
            "NOTICE_BLOCK": "",
        }
        if extra:
            vals.update(extra)
        return render_html(self.web_dir / filename, vals, raw_keys={"NOTICE_BLOCK"})

    def _error_page(self, code: int, title: str, message: str, extra_headers: list[str] | None = None) -> bytes:
        body = self._render("error.html", extra={"STATUS_CODE": str(code), "STATUS_TITLE": title, "MESSAGE": message})
        return http_response(code, title, body, extra_headers=extra_headers)

    def _valid_session(self, cookie_header: str, src_ip: str) -> bool:
        now = time.monotonic()
        for tok in [t for t, (_, exp) in self._sessions.items() if exp < now]:
            self._sessions.pop(tok, None)
        for part in cookie_header.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "NVR_SID" and v in self._sessions:
                owner, exp = self._sessions[v]
                if owner == src_ip and exp >= now:
                    return True
        return False

    def _create_session(self, src_ip: str) -> str:
        if len(self._sessions) >= 512:
            oldest = min(self._sessions.items(), key=lambda item: item[1][1])[0]
            self._sessions.pop(oldest, None)
        token = secrets.token_hex(16)
        self._sessions[token] = (src_ip, time.monotonic() + 3600.0)
        return token

    def _emit_http(self, src_ip: str, src_port: int, cid: str, ev: str, out: str, m: str, p: str, ua: str | None, **ex: str | None) -> None:
        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.http_port,
            transport="tcp", protocol="http", connection_id=cid,
            event_type=ev, outcome=out, method=m, path=p, user_agent=ua, **ex,
        )

    def _dispatch_http(
        self, src_ip: str, src_port: int, cid: str, method: str, raw_path: str, headers: dict[str, str], body: bytes
    ) -> bytes:
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        split = urllib.parse.urlsplit(raw_path)
        path = split.path or "/"
        ua = headers.get("user-agent")
        now = time.monotonic()

        if now < state.reboot_until:
            self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
            wait_left = max(1, int(state.reboot_until - now))
            return self._error_page(503, "Service Unavailable", "Recorder is restarting.", [f"Retry-After: {wait_left}"])

        authed = self._valid_session(headers.get("cookie", ""), src_ip)
        blocked = self.policy.check_http_policy(
            src_ip, method, path, authed=authed,
            emit_fn=lambda ev, out, **ex: self._emit_http(src_ip, src_port, cid, ev, out, method, raw_path, ua, **ex),
            error_fn=self._error_page,
        )
        if blocked is not None:
            return blocked
        if method == "GET" and path in ("/", "/login"):
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("status.html" if (authed and path == "/") else "login.html", state))

        if method == "POST" and path == "/login":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            u, p = (form.get("username") or [""])[0], (form.get("password") or [""])[0]
            eu, ep = self._effective_credentials(state)
            ok = hmac.compare_digest(u, eu) and hmac.compare_digest(p, ep)
            self._emit_http(src_ip, src_port, cid, "auth_attempt", "success" if ok else "failure", method, raw_path, ua, username=u, password=p)
            if ok:
                sid = self._create_session(src_ip)
                return http_response(302, "Found", b"", extra_headers=[f"Set-Cookie: NVR_SID={sid}; Path=/; HttpOnly", "Location: /status"])
            return http_response(401, "Unauthorized", self._render("login.html", state, {"NOTICE_BLOCK": '<div class="err">Invalid credentials.</div>'}))

        if method == "GET" and path == "/logout":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(302, "Found", b"", extra_headers=["Set-Cookie: NVR_SID=deleted; Path=/; Max-Age=0", "Location: /"])

        if not authed:
            self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
            if path == "/snapshot.jpg":
                return self._error_page(401, "Unauthorized", "Authentication required.")
            return http_response(302, "Found", b"", extra_headers=["Location: /"])

        return self._dispatch_authed_http(src_ip, src_port, cid, method, raw_path, path, split.query, headers, body, state)

    def _dispatch_authed_http(
        self,
        src_ip: str,
        src_port: int,
        cid: str,
        method: str,
        raw_path: str,
        path: str,
        query: str,
        headers: dict[str, str],
        body: bytes,
        state: DvrState,
    ) -> bytes:
        ua = headers.get("user-agent")
        s = self._refresh_settings()

        if method == "GET" and path == "/status":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("status.html", state))

        if method == "GET" and path == "/snapshot.jpg":
            qs = urllib.parse.parse_qs(query)
            raw_ch = (qs.get("ch") or ["1"])[0]
            ch = min(16, max(1, int(raw_ch))) if raw_ch.isdigit() else 1
            self._emit_http(src_ip, src_port, cid, "read", "success", method, raw_path, ua, details=f"channel={ch}")
            frame = render_dvr_snapshot(s, state, self.logger.device_ip, ch)
            return http_response(200, "OK", frame, content_type="image/jpeg", extra_headers=["Cache-Control: no-store"])

        if method == "GET" and path == "/storage":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("storage.html", state))

        if method == "POST" and path == "/storage":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            if (form.get("action") or [""])[0] == "format":
                state.disk_status = "Re-indexed (2 x 4TB RAID1 Clean)"
                self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details="storage_reindex=true")
                return http_response(200, "OK", self._render("storage.html", state, {"NOTICE_BLOCK": '<div class="ok">Storage volume re-indexed cleanly.</div>'}))
            raw_ret = (form.get("retention_days") or [""])[0].strip()
            if raw_ret.isdigit():
                state.retention_days = max(7, min(90, int(raw_ret)))
            mode = (form.get("recording_mode") or [""])[0].strip()
            if mode in RECORDING_MODES:
                state.recording_mode = mode
            self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details=f"retention={state.retention_days};mode={state.recording_mode}")
            return http_response(200, "OK", self._render("storage.html", state, {"NOTICE_BLOCK": '<div class="ok">Recording policy updated.</div>'}))

        if method == "GET" and path == "/network":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("network.html", state))

        if method == "POST" and path == "/network":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            state.hostname = sanitize_form_value((form.get("hostname") or [""])[0], state.hostname, 63)
            state.ntp_server = sanitize_form_value((form.get("ntp_server") or [""])[0], state.ntp_server, 128)
            new_pw = (form.get("new_password") or [""])[0]
            if new_pw:
                state.web_password = sanitize_text(new_pw, 64) or ""
            self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details=f"hostname={state.hostname};ntp={state.ntp_server}")
            return http_response(200, "OK", self._render("network.html", state, {"NOTICE_BLOCK": '<div class="ok">Network settings applied.</div>'}))

        if method == "GET" and path == "/system":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("system.html", state))

        if method == "POST" and path == "/system/upload":
            try:
                fname, size, digest = parse_multipart_upload(headers.get("content-type", ""), body)
                self._emit_http(src_ip, src_port, cid, "upload_attempt", "success", method, raw_path, ua, details=f"filename={fname};size={size};sha256={digest}")
                notice = f'<div class="ok">Firmware {html.escape(fname)} staged ({size} bytes, SHA-256: {digest[:16]}...).</div>'
                return http_response(200, "OK", self._render("system.html", state, {"NOTICE_BLOCK": notice}))
            except ValueError as exc:
                self._emit_http(src_ip, src_port, cid, "upload_attempt", "failure", method, raw_path, ua, details=str(exc))
                return self._error_page(400, "Bad Request", "Invalid firmware upload.")

        if method == "POST" and path == "/system/reboot":
            state.reboot_until = time.monotonic() + self.reboot_duration_s
            state.boot_monotonic = state.reboot_until
            self._emit_http(src_ip, src_port, cid, "command", "success", method, raw_path, ua, command="reboot", details=f"duration_s={int(self.reboot_duration_s)}")
            return self._error_page(503, "Service Unavailable", "Recorder rebooting.", [f"Retry-After: {max(1, int(self.reboot_duration_s))}"])

        self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
        return self._error_page(404, "Not Found", "Resource not found.")

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        cid = f"http-{uuid.uuid4().hex[:12]}"
        try:
            req = await read_http_request(reader, self.max_header_bytes, self.max_body_bytes, self.timeout_s)
            if req is None:
                return
            await self.policy.maybe_tarpit(src_ip)
            writer.write(self._dispatch_http(src_ip, src_port, cid, *req))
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

    async def _handle_rtsp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        cid = f"rtsp-{uuid.uuid4().hex[:12]}"
        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port, transport="tcp", protocol="rtsp", connection_id=cid, event_type="connect", outcome="success")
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
                s = self._refresh_settings()
                self.policy.sync_reset(self.states, self._sessions.clear)
                state = self.states.get(src_ip, s, self._boot_monotonic)
                act = await self.policy.maybe_tarpit(src_ip)
                server_hdr = f"{s.get('model', 'HV-1608N')}-RTSP/1.0"
                lines = raw_msg.decode("latin-1", errors="replace").split("\r\n")
                parts = lines[0].split(" ")
                verb = parts[0].upper() if parts else "UNKNOWN"
                uri = parts[1] if len(parts) > 1 else "*"
                headers = {k.strip().lower(): v.strip() for ln in lines[1:] if ":" in ln for k, _, v in [ln.partition(":")]}
                cseq = sanitize_text(headers.get("cseq", "1"), 16) or "1"
                ua = headers.get("user-agent")

                if time.monotonic() < state.reboot_until or act == "quarantine":
                    writer.write(("\r\n".join(["RTSP/1.0 503 Service Unavailable", f"CSeq: {cseq}", f"Server: {server_hdr}", "Connection: close"]) + "\r\n\r\n").encode("ascii"))
                    await writer.drain()
                    return
                body = ""
                if verb == "OPTIONS":
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port, transport="tcp", protocol="rtsp", connection_id=cid, event_type="read", outcome="success", method=verb, path=uri, user_agent=ua)
                    hdrs = ["RTSP/1.0 200 OK", f"CSeq: {cseq}", f"Server: {server_hdr}", "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN"]
                elif verb == "TEARDOWN":
                    writer.write(("\r\n".join(["RTSP/1.0 200 OK", f"CSeq: {cseq}", f"Server: {server_hdr}", "Connection: close"]) + "\r\n\r\n").encode("ascii"))
                    await writer.drain()
                    return
                elif verb in ("DESCRIBE", "SETUP", "PLAY"):
                    parsed = parse_basic_auth(headers.get("authorization", ""))
                    eu, ep = self._effective_credentials(state)
                    if parsed is not None:
                        u, p = parsed
                        ok = (act != "deny_auth") and hmac.compare_digest(u, eu) and hmac.compare_digest(p, ep)
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port, transport="tcp", protocol="rtsp", connection_id=cid, event_type="auth_attempt", outcome="success" if ok else "failure", username=u, password=p, method=verb, path=uri, user_agent=ua, details="policy=deny_auth" if act == "deny_auth" else None)
                    else:
                        ok = False
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port, transport="tcp", protocol="rtsp", connection_id=cid, event_type="read", outcome="failure", method=verb, path=uri, user_agent=ua)
                    if not ok:
                        hdrs = ["RTSP/1.0 401 Unauthorized", f"CSeq: {cseq}", f"Server: {server_hdr}", f'WWW-Authenticate: Basic realm="{s.get("model", "HV-1608N")}"']
                    elif verb == "DESCRIBE":
                        sdp = f"v=0\r\no=- 0 0 IN IP4 {self.logger.device_ip}\r\ns={s.get('vendor')} {s.get('model')}\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
                        hdrs = ["RTSP/1.0 200 OK", f"CSeq: {cseq}", f"Server: {server_hdr}", "Content-Type: application/sdp", f"Content-Length: {len(sdp)}"]
                        body = sdp
                    else:
                        hdrs = ["RTSP/1.0 200 OK", f"CSeq: {cseq}", f"Server: {server_hdr}", "Session: 88210412"]
                else:
                    hdrs = ["RTSP/1.0 405 Method Not Allowed", f"CSeq: {cseq}", f"Server: {server_hdr}"]
                writer.write(("\r\n".join(hdrs) + "\r\n\r\n" + body).encode("ascii"))
                await writer.drain()
        except Exception:
            pass
        finally:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.rtsp_port, transport="tcp", protocol="rtsp", connection_id=cid, event_type="disconnect", outcome="unknown")
            self.limiter.release(src_ip)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _tail_cowrie_logs(self) -> None:
        offset = 0
        while True:
            self._refresh_settings()
            if self._cowrie_json_path:
                offset = tail_cowrie_json_file(
                    self._cowrie_json_path,
                    offset,
                    logger=self.logger,
                    default_dst_port=self.telnet_port_target,
                    default_protocol="telnet",
                )
            await asyncio.sleep(0.5)

    async def start(self, host: str = "0.0.0.0", start_cowrie: bool = True) -> None:
        self._http_server = await asyncio.start_server(self._handle_http, host, self.http_port_target)
        self._rtsp_server = await asyncio.start_server(self._handle_rtsp, host, self.rtsp_port_target)
        self.http_port = int(self._http_server.sockets[0].getsockname()[1])
        self.rtsp_port = int(self._rtsp_server.sockets[0].getsockname()[1])
        if start_cowrie:
            self._configure_cowrie(restart=False)
            cfg_path = self.cowrie_runtime_dir / "etc" / "cowrie.cfg"
            self._cowrie_proc = start_cowrie_process(cfg_path)
            self._cowrie_tail_task = asyncio.create_task(self._tail_cowrie_logs())

    async def stop(self) -> None:
        if self._cowrie_tail_task:
            self._cowrie_tail_task.cancel()
        if self._cowrie_proc:
            self._cowrie_proc.terminate()
        for srv in (self._http_server, self._rtsp_server):
            if srv:
                srv.close()
                await srv.wait_closed()


async def run_forever() -> None:
    settings_path = Path(os.environ.get("TRAPSIG_SETTINGS_FILE", DEFAULT_SETTINGS_PATH))
    settings = load_settings(DEFAULT_SETTINGS_PATH, settings_path)
    logger = EventLogger(
        log_path=Path(os.environ.get("TRAPSIG_LOG_FILE", DEFAULT_LOG_PATH)),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "vm-a"),
        device_id=str(settings.get("id", "dvr-recorder")),
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    device = DvrRecorderDevice(settings, logger, settings_path=settings_path)
    await device.start("0.0.0.0", start_cowrie=True)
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
