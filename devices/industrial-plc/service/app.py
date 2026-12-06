"""Bounded Modbus/TCP (502), HTTP (80), and FTP (21) handler for industrial-plc."""

from __future__ import annotations

import asyncio
import hmac
import html
import os
import secrets
import signal
import struct
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEVICE_DIR = Path(__file__).resolve().parent.parent
for _cand in (DEVICE_DIR, DEVICE_DIR.parent):
    if (_cand / "_shared").is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))
        break

from _shared.action_policy import ActionPolicyStore  # noqa: E402
from _shared.device_base import (  # noqa: E402
    BaseAttackerState,
    ConnectionLimiter,
    EventLogger,
    TTLStateStore,
    format_uptime,
    http_response,
    load_settings,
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


@dataclass
class PlcState(BaseAttackerState):
    hostname: str = "plc-line-01"
    coils: list[bool] = field(default_factory=lambda: [True] + [False] * 15)
    registers: list[int] = field(default_factory=lambda: [1, 1200, 68, 85] + [0] * 12)
    web_password: str | None = None


def _state_factory(settings: dict[str, Any], boot: float) -> PlcState:
    plc = settings.get("plc", {})
    coils = [bool(plc.get("valve_open", True))] + [False] * 15
    run_val = 1 if str(plc.get("run_mode", "RUN")).upper() == "RUN" else 0
    regs = [
        run_val,
        int(plc.get("line_speed_rpm", 1200)),
        int(plc.get("tank_level_pct", 68)),
        int(plc.get("temp_limit_c", 85)),
    ] + [0] * 12
    return PlcState(boot_monotonic=boot, hostname=str(settings.get("hostname", "plc-line-01")), coils=coils, registers=regs)


def _sync_state(state: PlcState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))
    state.web_password = None


class IndustrialPlcDevice:
    """Async Modbus/TCP + HTTP + FTP PLC device with per-IP isolated register state."""

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        modbus_port_override: int | None = None,
        ftp_port_override: int | None = None,
        settings_path: Path | None = None,
        action_policy: ActionPolicyStore | None = None,
    ) -> None:
        self.settings_path = settings_path
        self._settings_mtime = -1.0
        self.settings = settings if settings is not None else load_settings(DEFAULT_SETTINGS_PATH, settings_path)
        self._record_mtime()
        self.logger = logger
        self.web_dir = web_dir
        self.http_port_target = http_port_override if http_port_override is not None else service_port(self.settings, "http", 80)
        self.modbus_port_target = modbus_port_override if modbus_port_override is not None else service_port(self.settings, "modbus", 502)
        self.ftp_port_target = ftp_port_override if ftp_port_override is not None else service_port(self.settings, "ftp", 21)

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
        self._http_srv: asyncio.AbstractServer | None = None
        self._modbus_srv: asyncio.AbstractServer | None = None
        self._ftp_srv: asyncio.AbstractServer | None = None
        self.http_port = self.http_port_target
        self.modbus_port = self.modbus_port_target
        self.ftp_port = self.ftp_port_target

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
            except Exception:
                pass
        return self.settings

    def _effective_credentials(self, state: PlcState | None = None) -> tuple[str, str]:
        creds = self._refresh_settings().get("credentials", {})
        user = str(creds.get("username", ""))
        pwd = str(creds.get("password", ""))
        if state is not None and state.web_password is not None:
            pwd = state.web_password
        return user, pwd

    def _render(self, filename: str, state: PlcState | None = None, extra: dict[str, str] | None = None) -> bytes:
        s = self._refresh_settings()
        st = state or _state_factory(s, self._boot_monotonic)
        run_mode = "RUN" if st.registers[0] else "STOP"
        vals = {
            "VENDOR": str(s.get("vendor", "")),
            "MODEL": str(s.get("model", "")),
            "FIRMWARE": str(s.get("firmware", "")),
            "SERIAL": str(s.get("serial", "")),
            "HOSTNAME": st.hostname,
            "DEVICE_IP": self.logger.device_ip,
            "UPTIME": format_uptime(time.monotonic() - st.boot_monotonic),
            "RUN_MODE": run_mode,
            "MODE_RUN": "selected" if run_mode == "RUN" else "",
            "MODE_STOP": "selected" if run_mode == "STOP" else "",
            "LINE_SPEED": str(st.registers[1]),
            "TANK_LEVEL": str(st.registers[2]),
            "TEMP_LIMIT": str(st.registers[3]),
            "VALVE_STATE": "OPEN" if st.coils[0] else "CLOSED",
            "VALVE_OPEN": "selected" if st.coils[0] else "",
            "VALVE_CLOSED": "selected" if not st.coils[0] else "",
            "NOTICE_BLOCK": "",
        }
        if extra:
            vals.update(extra)
        return render_html(self.web_dir / filename, vals, raw_keys={"NOTICE_BLOCK"})

    def _error_page(self, code: int, title: str, message: str, extra_headers: list[str] | None = None) -> bytes:
        return http_response(
            code, title,
            self._render("error.html", extra={"STATUS_CODE": str(code), "STATUS_TITLE": title, "MESSAGE": message}),
            extra_headers=extra_headers,
        )

    def _valid_session(self, cookie: str, src_ip: str) -> bool:
        now = time.monotonic()
        for tok in [t for t, (_, exp) in self._sessions.items() if exp < now]:
            self._sessions.pop(tok, None)
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "PLC_SID" and v in self._sessions:
                owner, exp = self._sessions[v]
                if owner == src_ip and exp >= now:
                    return True
        return False

    def _create_session(self, src_ip: str) -> str:
        if len(self._sessions) >= 512:
            oldest = min(self._sessions.items(), key=lambda item: item[1][1])[0]
            self._sessions.pop(oldest, None)
        tok = secrets.token_hex(16)
        self._sessions[tok] = (src_ip, time.monotonic() + 3600.0)
        return tok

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
        state = self.states.get(src_ip, s, self._boot_monotonic)
        path = urllib.parse.urlsplit(raw_path).path or "/"
        ua = headers.get("user-agent")
        now = time.monotonic()

        if now < state.reboot_until:
            self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
            wait_left = max(1, int(state.reboot_until - now))
            return self._error_page(503, "Service Unavailable", "PLC CPU restarting.", [f"Retry-After: {wait_left}"])

        authed = self._valid_session(headers.get("cookie", ""), src_ip)
        self.policy.sync_reset(self.states, self._sessions.clear)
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
                return http_response(302, "Found", b"", extra_headers=[f"Set-Cookie: PLC_SID={sid}; Path=/; HttpOnly", "Location: /status"])
            return http_response(401, "Unauthorized", self._render("login.html", state, {"NOTICE_BLOCK": '<div class="err">Invalid operator login.</div>'}))

        if method == "GET" and path == "/logout":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(302, "Found", b"", extra_headers=["Set-Cookie: PLC_SID=deleted; Path=/; Max-Age=0", "Location: /"])

        if not authed:
            self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
            return http_response(302, "Found", b"", extra_headers=["Location: /"])

        if method == "GET" and path == "/status":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("status.html", state))

        if method == "GET" and path == "/registers":
            self._emit_http(src_ip, src_port, cid, "read", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("registers.html", state))

        if method == "POST" and path == "/registers":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            mode = (form.get("run_mode") or ["RUN"])[0].upper()
            state.registers[0] = 1 if mode == "RUN" else 0
            for idx, name, lo, hi in ((1, "line_speed", 0, 5000), (2, "tank_level", 0, 100), (3, "temp_limit", 20, 200)):
                val = (form.get(name) or [""])[0].strip()
                if val.isdigit():
                    state.registers[idx] = max(lo, min(hi, int(val)))
            valve = (form.get("valve_open") or ["1"])[0]
            state.coils[0] = valve in ("1", "true", "OPEN")
            state.hostname = sanitize_form_value((form.get("hostname") or [state.hostname])[0], state.hostname, 63)
            new_pw = (form.get("new_password") or [""])[0]
            if new_pw:
                state.web_password = sanitize_text(new_pw, 64) or ""
            details = f"mode={mode};rpm={state.registers[1]};valve={state.coils[0]}"
            self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details=details)
            return http_response(200, "OK", self._render("registers.html", state, {"NOTICE_BLOCK": '<div class="ok">PLC registers updated.</div>'}))

        if method == "GET" and path == "/system":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("system.html", state))

        if method == "POST" and path == "/system/upload":
            try:
                fname, size, digest = parse_multipart_upload(headers.get("content-type", ""), body)
                self._emit_http(src_ip, src_port, cid, "upload_attempt", "success", method, raw_path, ua, details=f"filename={fname};size={size};sha256={digest}")
                notice = f'<div class="ok">Ladder logic {html.escape(fname)} verified ({size} bytes, SHA-256: {digest[:16]}...).</div>'
                return http_response(200, "OK", self._render("system.html", state, {"NOTICE_BLOCK": notice}))
            except ValueError as exc:
                self._emit_http(src_ip, src_port, cid, "upload_attempt", "failure", method, raw_path, ua, details=str(exc))
                return self._error_page(400, "Bad Request", "Invalid project upload.")

        if method == "POST" and path == "/system/reboot":
            state.reboot_until = time.monotonic() + self.reboot_duration_s
            state.boot_monotonic = state.reboot_until
            self._emit_http(src_ip, src_port, cid, "command", "success", method, raw_path, ua, command="reboot")
            return self._error_page(503, "Service Unavailable", "PLC warm reset in progress.", [f"Retry-After: {max(1, int(self.reboot_duration_s))}"])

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

    def _modbus_exception(self, tx: int, uid: int, fc: int, code: int) -> bytes:
        pdu = struct.pack(">BB", fc | 0x80, code)
        return struct.pack(">HHHB", tx, 0, len(pdu) + 1, uid) + pdu

    def _process_modbus_adu(self, src_ip: str, src_port: int, cid: str, tx: int, uid: int, pdu: bytes) -> bytes:
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        if not pdu:
            return self._modbus_exception(tx, uid, 0, 1)
        fc = pdu[0]
        act = self.policy.current_action(src_ip)
        if time.monotonic() < state.reboot_until or act == "quarantine":
            if act == "quarantine":
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="read", outcome="failure", command=f"fc{fc}", details="policy=quarantine")
            return self._modbus_exception(tx, uid, fc, 6)  # Server Device Busy
        if act == "read_only" and fc in (5, 6, 15, 16):
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="write", outcome="failure", command=f"fc{fc}", details="policy=read_only")
            return self._modbus_exception(tx, uid, fc, 4)  # Write rejected under read_only

        def wrap(resp_pdu: bytes) -> bytes:
            return struct.pack(">HHHB", tx, 0, len(resp_pdu) + 1, uid) + resp_pdu

        if fc in (1, 2) and len(pdu) == 5:
            addr, count = struct.unpack(">HH", pdu[1:5])
            if count < 1 or addr + count > len(state.coils):
                return self._modbus_exception(tx, uid, fc, 2)
            bits = state.coils[addr : addr + count]
            packed = bytearray((count + 7) // 8)
            for idx, b in enumerate(bits):
                if b:
                    packed[idx // 8] |= 1 << (idx % 8)
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="read", outcome="success", command=f"fc{fc} addr={addr} count={count}")
            return wrap(struct.pack(">BB", fc, len(packed)) + bytes(packed))

        if fc in (3, 4) and len(pdu) == 5:
            addr, count = struct.unpack(">HH", pdu[1:5])
            if count < 1 or addr + count > len(state.registers):
                return self._modbus_exception(tx, uid, fc, 2)
            vals = state.registers[addr : addr + count]
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="read", outcome="success", command=f"fc{fc} addr={addr} count={count}")
            return wrap(struct.pack(">BB", fc, count * 2) + b"".join(struct.pack(">H", v & 0xFFFF) for v in vals))

        if fc == 5 and len(pdu) == 5:
            addr, val = struct.unpack(">HH", pdu[1:5])
            if addr >= len(state.coils) or val not in (0x0000, 0xFF00):
                return self._modbus_exception(tx, uid, fc, 2 if addr >= len(state.coils) else 3)
            state.coils[addr] = val == 0xFF00
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="write", outcome="success", command=f"fc5 addr={addr} val={state.coils[addr]}")
            return wrap(pdu[:5])

        if fc == 6 and len(pdu) == 5:
            addr, val = struct.unpack(">HH", pdu[1:5])
            if addr >= len(state.registers):
                return self._modbus_exception(tx, uid, fc, 2)
            state.registers[addr] = val
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="write", outcome="success", command=f"fc6 addr={addr} val={val}")
            return wrap(pdu[:5])

        if fc == 15 and len(pdu) >= 6:
            addr, count, byte_cnt = struct.unpack(">HHB", pdu[1:6])
            if count < 1 or addr + count > len(state.coils) or len(pdu) < 6 + byte_cnt:
                return self._modbus_exception(tx, uid, fc, 2)
            for idx in range(count):
                state.coils[addr + idx] = bool((pdu[6 + idx // 8] >> (idx % 8)) & 1)
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="write", outcome="success", command=f"fc15 addr={addr} count={count}")
            return wrap(struct.pack(">BHH", fc, addr, count))

        if fc == 16 and len(pdu) >= 6:
            addr, count, byte_cnt = struct.unpack(">HHB", pdu[1:6])
            if count < 1 or addr + count > len(state.registers) or byte_cnt != count * 2 or len(pdu) < 6 + byte_cnt:
                return self._modbus_exception(tx, uid, fc, 2)
            for idx in range(count):
                state.registers[addr + idx] = struct.unpack(">H", pdu[6 + idx * 2 : 8 + idx * 2])[0]
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="write", outcome="success", command=f"fc16 addr={addr} count={count}")
            return wrap(struct.pack(">BHH", fc, addr, count))

        if fc == 43 and len(pdu) >= 4 and pdu[1] == 14:
            objects = [
                (0, str(s.get("vendor", "Alder Automation")).encode("ascii", errors="ignore")),
                (1, str(s.get("model", "AA-M400")).encode("ascii", errors="ignore")),
                (2, str(s.get("firmware", "3.6.2")).encode("ascii", errors="ignore")),
            ]
            body = b"".join(struct.pack(">BB", oid, len(b)) + b for oid, b in objects)
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="read", outcome="success", command="fc43 device_id")
            return wrap(struct.pack(">BBBBBBB", 43, 14, 1, 1, 0, 0, len(objects)) + body)

        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="read", outcome="failure", command=f"fc{fc}")
        return self._modbus_exception(tx, uid, fc, 1)

    async def _handle_modbus(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        cid = f"modbus-{uuid.uuid4().hex[:12]}"
        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="connect", outcome="success")
        try:
            for _ in range(64):
                hdr = await asyncio.wait_for(reader.readexactly(7), timeout=self.timeout_s)
                tx, proto, length, uid = struct.unpack(">HHHB", hdr)
                if proto != 0 or length < 2 or length > 260:
                    return
                pdu = await asyncio.wait_for(reader.readexactly(length - 1), timeout=self.timeout_s)
                await self.policy.maybe_tarpit(src_ip)
                writer.write(self._process_modbus_adu(src_ip, src_port, cid, tx, uid, pdu))
                await writer.drain()
        except Exception:
            pass
        finally:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="disconnect", outcome="unknown")
            self.limiter.release(src_ip)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_ftp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        cid = f"ftp-{uuid.uuid4().hex[:12]}"
        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.ftp_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="connect", outcome="success")
        pending_user = ""
        authed = False
        try:
            s = self._refresh_settings()
            writer.write(f"220 {s.get('model', 'AA-M400')} FTP Service Ready\r\n".encode("ascii"))
            await writer.drain()
            for _ in range(32):
                line = await asyncio.wait_for(reader.readline(), timeout=self.timeout_s)
                if not line or len(line) > self.max_header_bytes:
                    break
                text = line.decode("latin-1", errors="replace").strip()
                if not text:
                    continue
                verb, _, arg = text.partition(" ")
                cmd = verb.upper()
                s = self._refresh_settings()
                self.policy.sync_reset(self.states, self._sessions.clear)
                state = self.states.get(src_ip, s, self._boot_monotonic)
                act = await self.policy.maybe_tarpit(src_ip)

                if act == "quarantine":
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.ftp_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="command", outcome="failure", command=text, details="policy=quarantine")
                    writer.write(b"421 Service temporarily restricted.\r\n")
                    await writer.drain()
                    break
                if cmd == "USER":
                    pending_user = arg.strip()
                    reply = "331 Password required.\r\n"
                elif cmd == "PASS":
                    pwd = arg.strip()
                    eu, ep = self._effective_credentials(state)
                    ok = (act != "deny_auth") and hmac.compare_digest(pending_user, eu) and hmac.compare_digest(pwd, ep)
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.ftp_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="auth_attempt", outcome="success" if ok else "failure", username=pending_user, password=pwd, details="policy=deny_auth" if act == "deny_auth" else None)
                    authed = ok
                    reply = "230 Operator logged in.\r\n" if ok else ("530 Account locked.\r\n" if act == "deny_auth" else "530 Login incorrect.\r\n")
                elif cmd == "SYST":
                    reply = "215 UNIX Type: L8\r\n"
                elif cmd == "FEAT":
                    reply = "211-Features:\r\n UTF8\r\n211 End\r\n"
                elif cmd == "QUIT":
                    writer.write(b"221 Goodbye.\r\n")
                    await writer.drain()
                    break
                elif not authed:
                    reply = "530 Not logged in.\r\n"
                elif cmd in ("PWD", "XPWD"):
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.ftp_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="command", outcome="success", command=text)
                    reply = '257 "/flash" is current directory.\r\n'
                elif cmd in ("CWD", "TYPE", "NOOP"):
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.ftp_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="command", outcome="success", command=text)
                    reply = "200 Command okay.\r\n"
                elif cmd == "STOR" and act == "read_only":
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.ftp_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="upload_attempt", outcome="failure", command=text, path=arg.strip() or None, details="policy=read_only")
                    reply = "550 Media is write-protected.\r\n"
                elif cmd in ("STOR", "RETR", "LIST", "NLST"):
                    ev_t = "upload_attempt" if cmd == "STOR" else "read"
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.ftp_port, transport="tcp", protocol="ftp", connection_id=cid, event_type=ev_t, outcome="failure", command=text, path=arg.strip() or None)
                    reply = "425 Use passive data port or web interface.\r\n"
                else:
                    reply = "502 Command not implemented.\r\n"
                writer.write(reply.encode("ascii"))
                await writer.drain()
        except Exception:
            pass
        finally:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.ftp_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="disconnect", outcome="unknown")
            self.limiter.release(src_ip)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self, host: str = "0.0.0.0") -> None:
        self._http_srv = await asyncio.start_server(self._handle_http, host, self.http_port_target)
        self._modbus_srv = await asyncio.start_server(self._handle_modbus, host, self.modbus_port_target)
        self._ftp_srv = await asyncio.start_server(self._handle_ftp, host, self.ftp_port_target)
        self.http_port = int(self._http_srv.sockets[0].getsockname()[1])
        self.modbus_port = int(self._modbus_srv.sockets[0].getsockname()[1])
        self.ftp_port = int(self._ftp_srv.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        for srv in (self._http_srv, self._modbus_srv, self._ftp_srv):
            if srv:
                srv.close()
                await srv.wait_closed()


async def run_forever() -> None:
    settings_path = Path(os.environ.get("TRAPSIG_SETTINGS_FILE", DEFAULT_SETTINGS_PATH))
    settings = load_settings(DEFAULT_SETTINGS_PATH, settings_path)
    logger = EventLogger(
        log_path=Path(os.environ.get("TRAPSIG_LOG_FILE", DEFAULT_LOG_PATH)),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "vm-b"),
        device_id=str(settings.get("id", "industrial-plc")),
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    device = IndustrialPlcDevice(settings, logger, settings_path=settings_path)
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
