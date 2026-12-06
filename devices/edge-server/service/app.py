"""Bounded SSH (Cowrie), Redis (6379), and HTTP (80) service for edge-server."""

from __future__ import annotations

import asyncio
import fnmatch
import hmac
import html
import json
import os
import secrets
import signal
import subprocess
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
class EdgeState(BaseAttackerState):
    hostname: str = "bc220-edge"
    web_password: str | None = None
    kv: dict[str, str] = field(
        default_factory=lambda: {
            "telemetry:node": "line-analytics-01",
            "telemetry:rate_hz": "50",
            "config:ingest_mode": "active",
        }
    )


def _state_factory(settings: dict[str, Any], boot: float) -> EdgeState:
    edge = settings.get("edge", {})
    return EdgeState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "bc220-edge")),
        kv={
            "telemetry:node": str(edge.get("cluster_name", "line-analytics-01")),
            "telemetry:rate_hz": str(edge.get("telemetry_rate_hz", 50)),
            "config:ingest_mode": "active",
        },
    )


def _sync_state(state: EdgeState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))
    state.web_password = None


def _resp_bulk(val: str | None) -> bytes:
    if val is None:
        return b"$-1\r\n"
    raw = val.encode("utf-8", errors="replace")
    return f"${len(raw)}\r\n".encode("ascii") + raw + b"\r\n"


def _resp_array(items: list[str]) -> bytes:
    return f"*{len(items)}\r\n".encode("ascii") + b"".join(_resp_bulk(item) for item in items)


class EdgeServerDevice:
    """Async HTTP + Redis + Cowrie SSH edge server."""

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        redis_port_override: int | None = None,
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
        self.redis_port_target = redis_port_override if redis_port_override is not None else service_port(self.settings, "redis", 6379)
        self.ssh_port_target = service_port(self.settings, "ssh", 22)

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
        self._redis_srv: asyncio.AbstractServer | None = None
        self._cowrie_proc: subprocess.Popen[bytes] | None = None
        self._cowrie_tail_task: asyncio.Task[None] | None = None
        self._cowrie_json_path: Path | None = None
        self.http_port = self.http_port_target
        self.redis_port = self.redis_port_target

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

    def _effective_credentials(self, state: EdgeState | None = None) -> tuple[str, str]:
        creds = self._refresh_settings().get("credentials", {})
        user = str(creds.get("username", ""))
        pwd = str(creds.get("password", ""))
        if state is not None and state.web_password is not None:
            pwd = state.web_password
        return user, pwd

    def _render(self, filename: str, state: EdgeState | None = None, extra: dict[str, str] | None = None) -> bytes:
        s = self._refresh_settings()
        st = state or _state_factory(s, self._boot_monotonic)
        edge = s.get("edge", {})
        kv_rows = "".join(
            f"<tr><td>{html.escape(k)}</td><td>{html.escape(v)}</td></tr>"
            for k, v in sorted(st.kv.items())
        )
        vals = {
            "VENDOR": str(s.get("vendor", "")),
            "MODEL": str(s.get("model", "")),
            "FIRMWARE": str(s.get("firmware", "")),
            "SERIAL": str(s.get("serial", "")),
            "HOSTNAME": st.hostname,
            "DEVICE_IP": self.logger.device_ip,
            "CLUSTER_NAME": str(edge.get("cluster_name", "line-analytics-01")),
            "REDIS_VERSION": str(edge.get("redis_version", "7.2.4")),
            "KV_ROWS": kv_rows,
            "KV_COUNT": str(len(st.kv)),
            "UPTIME": format_uptime(time.monotonic() - st.boot_monotonic),
            "NOTICE_BLOCK": "",
        }
        if extra:
            vals.update(extra)
        return render_html(self.web_dir / filename, vals, raw_keys={"NOTICE_BLOCK", "KV_ROWS"})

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
            if k == "EDGE_SID" and v in self._sessions:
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
            return self._error_page(503, "Service Unavailable", "Edge server rebooting.", [f"Retry-After: {wait_left}"])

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
                return http_response(302, "Found", b"", extra_headers=[f"Set-Cookie: EDGE_SID={sid}; Path=/; HttpOnly", "Location: /status"])
            return http_response(401, "Unauthorized", self._render("login.html", state, {"NOTICE_BLOCK": '<div class="err">Invalid credentials.</div>'}))

        if method == "GET" and path == "/logout":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(302, "Found", b"", extra_headers=["Set-Cookie: EDGE_SID=deleted; Path=/; Max-Age=0", "Location: /"])

        if not authed:
            self._emit_http(src_ip, src_port, cid, "http_request", "failure", method, raw_path, ua)
            return http_response(302, "Found", b"", extra_headers=["Location: /"])

        if method == "GET" and path == "/status":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("status.html", state))

        if method == "GET" and path == "/datastore":
            self._emit_http(src_ip, src_port, cid, "read", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("datastore.html", state))

        if method == "POST" and path == "/datastore":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            key = sanitize_form_value((form.get("key") or [""])[0], "", 64)
            val = sanitize_form_value((form.get("value") or [""])[0], "", 256)
            if key and len(state.kv) < 64:
                state.kv[key] = val
                self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details=f"redis_key={key}")
                notice = f'<div class="ok">Set key {html.escape(key)} in datastore.</div>'
            else:
                notice = '<div class="err">Provide a valid key.</div>'
            return http_response(200, "OK", self._render("datastore.html", state, {"NOTICE_BLOCK": notice}))

        if method == "GET" and path == "/system":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("system.html", state))

        if method == "POST" and path == "/system":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            state.hostname = sanitize_form_value((form.get("hostname") or [state.hostname])[0], state.hostname, 63)
            new_pw = (form.get("new_password") or [""])[0]
            if new_pw:
                state.web_password = sanitize_text(new_pw, 64) or ""
            self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details=f"hostname={state.hostname}")
            return http_response(200, "OK", self._render("system.html", state, {"NOTICE_BLOCK": '<div class="ok">Host configuration updated.</div>'}))

        if method == "POST" and path == "/system/upload":
            try:
                fname, size, digest = parse_multipart_upload(headers.get("content-type", ""), body)
                self._emit_http(src_ip, src_port, cid, "upload_attempt", "success", method, raw_path, ua, details=f"filename={fname};size={size};sha256={digest}")
                notice = f'<div class="ok">Bundle {html.escape(fname)} staged ({size} bytes, SHA-256: {digest[:16]}...).</div>'
                return http_response(200, "OK", self._render("system.html", state, {"NOTICE_BLOCK": notice}))
            except ValueError as exc:
                self._emit_http(src_ip, src_port, cid, "upload_attempt", "failure", method, raw_path, ua, details=str(exc))
                return self._error_page(400, "Bad Request", "Invalid bundle upload.")

        if method == "POST" and path == "/system/reboot":
            state.reboot_until = time.monotonic() + self.reboot_duration_s
            state.boot_monotonic = state.reboot_until
            self._emit_http(src_ip, src_port, cid, "command", "success", method, raw_path, ua, command="reboot")
            return self._error_page(503, "Service Unavailable", "Edge server rebooting.", [f"Retry-After: {max(1, int(self.reboot_duration_s))}"])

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

    async def _read_redis_command(self, reader: asyncio.StreamReader) -> list[str] | None:
        line = await asyncio.wait_for(reader.readline(), timeout=self.timeout_s)
        if not line:
            return None
        if len(line) > self.max_header_bytes:
            raise ValueError("redis line too large")
        text = line.decode("utf-8", errors="replace").rstrip("\r\n")
        if not text:
            return []
        if not text.startswith("*"):
            return text.split()
        raw_n = text[1:].strip()
        if not raw_n.isdigit() or int(raw_n) > 16:
            raise ValueError("invalid redis array")
        args: list[str] = []
        for _ in range(int(raw_n)):
            hdr = await asyncio.wait_for(reader.readline(), timeout=self.timeout_s)
            if not hdr or not hdr.startswith(b"$"):
                raise ValueError("invalid redis bulk header")
            blen = int(hdr[1:].strip())
            if blen < 0 or blen > self.max_body_bytes:
                raise ValueError("invalid redis bulk length")
            payload = await asyncio.wait_for(reader.readexactly(blen + 2), timeout=self.timeout_s)
            args.append(payload[:blen].decode("utf-8", errors="replace"))
        return args

    async def _handle_redis(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        cid = f"redis-{uuid.uuid4().hex[:12]}"
        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="connect", outcome="success")
        try:
            for _ in range(64):
                args = await self._read_redis_command(reader)
                if args is None:
                    break
                if not args:
                    continue
                cmd = args[0].upper()
                s = self._refresh_settings()
                self.policy.sync_reset(self.states, self._sessions.clear)
                state = self.states.get(src_ip, s, self._boot_monotonic)
                act = await self.policy.maybe_tarpit(src_ip)

                if time.monotonic() < state.reboot_until or act == "quarantine":
                    if act == "quarantine":
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="command", outcome="failure", command=cmd, details="policy=quarantine")
                        writer.write(b"-ERR server busy\r\n")
                    else:
                        writer.write(b"-ERR LOADING Redis is loading the dataset in memory\r\n")
                    await writer.drain()
                    break
                if cmd == "QUIT":
                    writer.write(b"+OK\r\n")
                    await writer.drain()
                    break
                if cmd == "PING":
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="command", outcome="success", command="PING")
                    writer.write(_resp_bulk(args[1]) if len(args) > 1 else b"+PONG\r\n")
                elif cmd == "AUTH":
                    eu, ep = self._effective_credentials(state)
                    user, pwd = (args[1], args[2]) if len(args) >= 3 else (eu, args[1] if len(args) == 2 else "")
                    ok = (act != "deny_auth") and hmac.compare_digest(user, eu) and hmac.compare_digest(pwd, ep)
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="auth_attempt", outcome="success" if ok else "failure", username=user, password=pwd, details="policy=deny_auth" if act == "deny_auth" else None)
                    writer.write(b"+OK\r\n" if ok else (b"-ERR account temporarily locked\r\n" if act == "deny_auth" else b"-WRONGPASS invalid username-password pair\r\n"))
                elif cmd == "INFO":
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="read", outcome="success", command="INFO")
                    ver = s.get("edge", {}).get("redis_version", "7.2.4")
                    info_txt = f"# Server\r\nredis_version:{ver}\r\nos:Linux {s.get('cowrie', {}).get('kernel_version', '6.1.0')}\r\ntcp_port:{self.redis_port}\r\n"
                    writer.write(_resp_bulk(info_txt))
                elif cmd == "KEYS":
                    pat = args[1] if len(args) > 1 else "*"
                    matches = [k for k in sorted(state.kv) if fnmatch.fnmatch(k, pat)]
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="read", outcome="success", command=f"KEYS {pat}")
                    writer.write(_resp_array(matches))
                elif cmd == "GET" and len(args) >= 2:
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="read", outcome="success", command=f"GET {args[1]}")
                    writer.write(_resp_bulk(state.kv.get(args[1])))
                elif cmd == "SET" and len(args) >= 3:
                    k, v = sanitize_form_value(args[1], "", 64), sanitize_form_value(args[2], "", 256)
                    if act == "read_only":
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="write", outcome="failure", command=f"SET {k}", details="policy=read_only")
                        writer.write(b"-READONLY You can't write against a read only replica.\r\n")
                    else:
                        if k and len(state.kv) < 64:
                            state.kv[k] = v
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="write", outcome="success", command=f"SET {k}")
                        writer.write(b"+OK\r\n")
                elif cmd == "DEL" and len(args) >= 2:
                    if act == "read_only":
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="write", outcome="failure", command=f"DEL {args[1]}", details="policy=read_only")
                        writer.write(b"-READONLY You can't write against a read only replica.\r\n")
                    else:
                        removed = sum(1 for k in args[1:] if state.kv.pop(k, None) is not None)
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="write", outcome="success", command=f"DEL {args[1]}")
                        writer.write(f":{removed}\r\n".encode("ascii"))
                elif cmd == "CONFIG" and len(args) >= 3 and args[1].upper() == "GET":
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="read", outcome="success", command=f"CONFIG GET {args[2]}")
                    writer.write(_resp_array(["port", str(self.redis_port)]) if args[2] in ("*", "port") else _resp_array([]))
                else:
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="command", outcome="failure", command=" ".join(args))
                    writer.write(f"-ERR unknown command '{args[0][:32]}'\r\n".encode("ascii", errors="ignore"))
                await writer.drain()
        except Exception:
            pass
        finally:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.redis_port, transport="tcp", protocol="redis", connection_id=cid, event_type="disconnect", outcome="unknown")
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
                    default_dst_port=self.ssh_port_target,
                    default_protocol="ssh",
                )
            await asyncio.sleep(0.5)

    async def start(self, host: str = "0.0.0.0", start_cowrie: bool = True) -> None:
        self._http_srv = await asyncio.start_server(self._handle_http, host, self.http_port_target)
        self._redis_srv = await asyncio.start_server(self._handle_redis, host, self.redis_port_target)
        self.http_port = int(self._http_srv.sockets[0].getsockname()[1])
        self.redis_port = int(self._redis_srv.sockets[0].getsockname()[1])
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
        for srv in (self._http_srv, self._redis_srv):
            if srv:
                srv.close()
                await srv.wait_closed()


async def run_forever() -> None:
    settings_path = Path(os.environ.get("TRAPSIG_SETTINGS_FILE", DEFAULT_SETTINGS_PATH))
    settings = load_settings(DEFAULT_SETTINGS_PATH, settings_path)
    logger = EventLogger(
        log_path=Path(os.environ.get("TRAPSIG_LOG_FILE", DEFAULT_LOG_PATH)),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "vm-c"),
        device_id=str(settings.get("id", "edge-server")),
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    device = EdgeServerDevice(settings, logger, settings_path=settings_path)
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
