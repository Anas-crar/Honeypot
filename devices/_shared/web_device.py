"""Shared bounded HTTP/auth/settings/policy server base used by TRAPSIG devices."""

from __future__ import annotations

import asyncio
import hmac
import html
import secrets
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Callable

from .action_policy import ActionPolicyStore
from .device_base import (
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
    sanitize_text,
    service_port,
)


class SharedHttpDevice:
    """Common HTTP server, cookie auth, settings hot-reload, upload, reboot, and policy enforcement."""

    cookie_name: str = "DEV_SID"
    http_server_header: str = "lighttpd/1.4.67"

    def __init__(
        self,
        *,
        default_settings_path: Path,
        web_dir: Path,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        state_factory: Callable[[dict[str, Any], float], BaseAttackerState],
        sync_fn: Callable[[Any, dict[str, Any]], None],
        http_port_override: int | None = None,
        settings_path: Path | None = None,
        action_policy: ActionPolicyStore | None = None,
    ) -> None:
        self.default_settings_path = default_settings_path
        self.web_dir = web_dir
        self.settings_path = settings_path
        self._settings_mtime = -1.0
        self.settings = settings if settings is not None else load_settings(default_settings_path, settings_path)
        self._record_mtime()
        self.logger = logger
        self.http_port_target = (
            http_port_override if http_port_override is not None else service_port(self.settings, "http", 80)
        )

        limits = self.settings.get("limits", {})
        self.max_header_bytes = int(limits.get("max_header_bytes", 4096))
        self.max_body_bytes = int(limits.get("max_body_bytes", 16384))
        self.timeout_s = float(limits.get("connection_timeout_s", 10))
        self.reboot_duration_s = float(limits.get("reboot_duration_s", 8))
        self.limiter = ConnectionLimiter(int(limits.get("max_conns_per_ip", 20)))
        self.states: TTLStateStore[Any] = TTLStateStore(
            factory=state_factory,
            ttl_s=float(limits.get("state_ttl_s", 3600)),
            max_ips=int(limits.get("max_tracked_ips", 256)),
            sync_fn=sync_fn,
        )
        self._boot_monotonic = time.monotonic()
        self._sessions: dict[str, tuple[str, float]] = {}
        self.policy = action_policy or ActionPolicyStore()
        self._http_srv: asyncio.AbstractServer | None = None
        self.http_port = self.http_port_target
        self._extra_servers: list[asyncio.AbstractServer] = []
        self._udp_transports: list[asyncio.DatagramTransport] = []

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
                    self.settings = load_settings(self.default_settings_path, self.settings_path)
                    self._settings_mtime = mtime
                    self._sessions.clear()
            except Exception:
                pass
        return self.settings

    def _effective_credentials(self) -> tuple[str, str]:
        creds = self._refresh_settings().get("credentials", {})
        return str(creds.get("username", "")), str(creds.get("password", ""))

    def _extra_render_values(self, state: Any) -> dict[str, str]:
        del state
        return {}

    def _render(self, filename: str, state: Any, extra: dict[str, str] | None = None) -> bytes:
        s = self._refresh_settings()
        vals: dict[str, str] = {
            "VENDOR": str(s.get("vendor", "")),
            "MODEL": str(s.get("model", "")),
            "NAME": str(s.get("name", "")),
            "FIRMWARE": str(s.get("firmware", "")),
            "SERIAL": str(s.get("serial", "")),
            "HOSTNAME": str(getattr(state, "hostname", s.get("hostname", ""))),
            "DEVICE_IP": self.logger.device_ip,
            "UPTIME": format_uptime(time.monotonic() - state.boot_monotonic),
            "NOTICE_BLOCK": "",
        }
        vals.update(self._extra_render_values(state))
        if extra:
            vals.update(extra)
        raw_keys = {"NOTICE_BLOCK"} | {k for k in vals if k.endswith("_ROWS") or k.endswith("_HTML")}
        return render_html(self.web_dir / filename, vals, raw_keys=raw_keys)

    def _error_page(self, status: int, title: str, msg: str, extra_headers: list[str] | None = None) -> bytes:
        s = self._refresh_settings()
        body = render_html(
            self.web_dir / "error.html",
            {
                "VENDOR": str(s.get("vendor", "")),
                "MODEL": str(s.get("model", "")),
                "STATUS_CODE": str(status),
                "STATUS_TITLE": title,
                "MESSAGE": msg,
            },
        )
        return http_response(
            status,
            title,
            body,
            extra_headers=extra_headers,
            server_header=self.http_server_header,
        )

    def _create_session(self, src_ip: str) -> str:
        now = time.monotonic()
        expired = [k for k, (_, exp) in self._sessions.items() if exp <= now]
        for k in expired:
            self._sessions.pop(k, None)
        if len(self._sessions) >= 512:
            self._sessions.clear()
        sid = secrets.token_urlsafe(18)
        self._sessions[sid] = (src_ip, now + 1800.0)
        return sid

    def _valid_session(self, cookie_hdr: str, src_ip: str) -> bool:
        prefix = f"{self.cookie_name}="
        for part in cookie_hdr.split(";"):
            k, _, v = part.strip().partition("=")
            if k == self.cookie_name:
                rec = self._sessions.get(v)
                if rec and rec[0] == src_ip and rec[1] > time.monotonic():
                    return True
        del prefix
        return False

    def _emit_http(
        self,
        src_ip: str,
        src_port: int,
        cid: str,
        event_type: str,
        outcome: str,
        method: str,
        path: str,
        ua: str | None,
        **extra: str | None,
    ) -> None:
        self.logger.emit(
            src_ip=src_ip,
            src_port=src_port,
            dst_port=self.http_port,
            transport="tcp",
            protocol="http",
            connection_id=cid,
            event_type=event_type,
            outcome=outcome,
            method=method,
            path=path,
            user_agent=ua,
            **extra,
        )

    def _handle_extra_http(
        self,
        *,
        src_ip: str,
        src_port: int,
        cid: str,
        method: str,
        path: str,
        raw_path: str,
        ua: str | None,
        body: bytes,
        state: Any,
    ) -> bytes | None:
        del src_ip, src_port, cid, method, path, raw_path, ua, body, state
        return None

    def _handle_http_request(
        self,
        src_ip: str,
        src_port: int,
        cid: str,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> bytes:
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        path = urllib.parse.urlsplit(raw_path).path or "/"
        ua = headers.get("user-agent")
        now = time.monotonic()

        if now < state.reboot_until:
            self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
            wait_left = max(1, int(state.reboot_until - now))
            return self._error_page(
                503,
                "Service Unavailable",
                f"{s.get('model', 'Device')} is restarting. Service will resume shortly.",
                [f"Retry-After: {wait_left}"],
            )

        authed = self._valid_session(headers.get("cookie", ""), src_ip)
        blocked = self.policy.check_http_policy(
            src_ip,
            method,
            path,
            authed=authed,
            emit_fn=lambda ev, out, **ex: self._emit_http(src_ip, src_port, cid, ev, out, method, raw_path, ua, **ex),
            error_fn=self._error_page,
        )
        if blocked is not None:
            return blocked

        if method == "GET" and path in ("/", "/login"):
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            tpl = "status.html" if (authed and path == "/") else "login.html"
            return http_response(200, "OK", self._render(tpl, state), server_header=self.http_server_header)

        if method == "POST" and path == "/login":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            u = (form.get("username") or [""])[0]
            p = (form.get("password") or [""])[0]
            eu, ep = self._effective_credentials()
            ok = hmac.compare_digest(u, eu) and hmac.compare_digest(p, ep)
            self._emit_http(
                src_ip,
                src_port,
                cid,
                "auth_attempt",
                "success" if ok else "failure",
                method,
                raw_path,
                ua,
                username=u,
                password=p,
            )
            if ok:
                sid = self._create_session(src_ip)
                return http_response(
                    302,
                    "Found",
                    b"",
                    extra_headers=[f"Set-Cookie: {self.cookie_name}={sid}; Path=/; HttpOnly", "Location: /status"],
                    server_header=self.http_server_header,
                )
            return http_response(
                401,
                "Unauthorized",
                self._render("login.html", state, {"NOTICE_BLOCK": '<div class="err">Invalid operator credentials.</div>'}),
                server_header=self.http_server_header,
            )

        if method == "GET" and path == "/logout":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(
                302,
                "Found",
                b"",
                extra_headers=[f"Set-Cookie: {self.cookie_name}=deleted; Path=/; Max-Age=0", "Location: /"],
                server_header=self.http_server_header,
            )

        if not authed:
            self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
            return http_response(
                302,
                "Found",
                b"",
                extra_headers=["Location: /"],
                server_header=self.http_server_header,
            )

        if method == "GET" and path == "/status":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("status.html", state), server_header=self.http_server_header)

        if method == "GET" and path == "/system":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("system.html", state), server_header=self.http_server_header)

        if method == "POST" and path == "/system/upload":
            try:
                fname, size, digest = parse_multipart_upload(headers.get("content-type", ""), body)
            except ValueError as exc:
                self._emit_http(src_ip, src_port, cid, "upload_attempt", "failure", method, raw_path, ua, details=str(exc))
                return self._error_page(400, "Bad Request", "Invalid firmware/configuration package upload.")
            self._emit_http(
                src_ip,
                src_port,
                cid,
                "upload_attempt",
                "success",
                method,
                raw_path,
                ua,
                details=f"filename={fname};size={size};sha256={digest}",
            )
            notice = f'<div class="ok">Package {html.escape(fname)} ({size} bytes, SHA-256 {digest[:12]}...) staged for verification.</div>'
            return http_response(
                200,
                "OK",
                self._render("system.html", state, {"NOTICE_BLOCK": notice}),
                server_header=self.http_server_header,
            )

        if method == "POST" and path == "/system/reboot":
            state.reboot_until = time.monotonic() + self.reboot_duration_s
            state.boot_monotonic = state.reboot_until
            self._emit_http(src_ip, src_port, cid, "command", "success", method, raw_path, ua, command="reboot")
            return self._error_page(
                503,
                "Service Unavailable",
                f"{s.get('model', 'Device')} warm reset in progress.",
                [f"Retry-After: {max(1, int(self.reboot_duration_s))}"],
            )

        extra_resp = self._handle_extra_http(
            src_ip=src_ip,
            src_port=src_port,
            cid=cid,
            method=method,
            path=path,
            raw_path=raw_path,
            ua=ua,
            body=body,
            state=state,
        )
        if extra_resp is not None:
            return extra_resp

        self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
        return self._error_page(404, "Not Found", "Resource not found.")

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = uuid.uuid4().hex[:12]
        if not self.limiter.acquire(src_ip):
            writer.write(self._error_page(429, "Too Many Requests", "Connection limit exceeded."))
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return
        try:
            await self.policy.maybe_tarpit(src_ip)
            parsed = await read_http_request(reader, self.max_header_bytes, self.max_body_bytes, self.timeout_s)
            if parsed is None:
                return
            method, raw_path, headers, body = parsed
            resp = self._handle_http_request(src_ip, src_port, cid, method, raw_path, headers, body)
            writer.write(resp)
            await writer.drain()
        except (ValueError, asyncio.TimeoutError) as exc:
            self._emit_http(
                src_ip,
                src_port,
                cid,
                "error",
                "failure",
                "UNKNOWN",
                "/",
                None,
                details=sanitize_text(str(exc), 200),
            )
            try:
                writer.write(self._error_page(400, "Bad Request", "Malformed or oversized HTTP request."))
                await writer.drain()
            except Exception:
                pass
        finally:
            self.limiter.release(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _start_extra_services(self, bind_host: str) -> None:
        del bind_host

    async def start(self, bind_host: str = "0.0.0.0") -> None:
        self._http_srv = await asyncio.start_server(self._handle_http, bind_host, self.http_port_target)
        self.http_port = int(self._http_srv.sockets[0].getsockname()[1])
        await self._start_extra_services(bind_host)

    async def stop(self) -> None:
        for tr in self._udp_transports:
            tr.close()
        self._udp_transports.clear()
        for srv in self._extra_servers:
            srv.close()
            await srv.wait_closed()
        self._extra_servers.clear()
        if self._http_srv is not None:
            self._http_srv.close()
            await self._http_srv.wait_closed()
            self._http_srv = None
