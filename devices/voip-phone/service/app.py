"""Bounded SIP (5060/udp), TFTP (69/udp), and HTTP (80/tcp) handler for voip-phone."""

from __future__ import annotations

import asyncio
import html
import os
import re
import signal
import struct
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass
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
    EventLogger,
    UdpRateLimiter,
    http_response,
    sanitize_text,
    service_port,
)
from _shared.web_device import SharedHttpDevice  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class VoipState(BaseAttackerState):
    hostname: str = "cl410-sip01"
    extension: str = "1042"
    sip_proxy: str = "pbx.clearline.local"
    codec: str = "G.722"
    line_status: str = "Registered"


def _state_factory(settings: dict[str, Any], boot: float) -> VoipState:
    vp = settings.get("voip", {})
    return VoipState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "cl410-sip01")),
        extension=str(vp.get("extension", "1042")),
        sip_proxy=str(vp.get("sip_proxy", "pbx.clearline.local")),
        codec=str(vp.get("codec", "G.722")),
        line_status=str(vp.get("line_status", "Registered")),
    )


def _sync_state(state: VoipState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


class _SipUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "VoipPhoneDevice") -> None:
        self.device = device
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        reply = self.device._process_sip_datagram(addr[0], addr[1], data)
        if reply:
            self.transport.sendto(reply, addr)


class _TftpUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "VoipPhoneDevice") -> None:
        self.device = device
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        reply = self.device._process_tftp_datagram(addr[0], addr[1], data)
        if reply:
            self.transport.sendto(reply, addr)


class VoipPhoneDevice(SharedHttpDevice):
    """Async SIP + TFTP + HTTP IP phone with per-IP registration & provisioning."""

    cookie_name = "VOIP_SID"
    http_server_header = "Clearline-Web/8.2"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        sip_port_override: int | None = None,
        tftp_port_override: int | None = None,
        settings_path: Path | None = None,
        action_policy: ActionPolicyStore | None = None,
    ) -> None:
        super().__init__(
            default_settings_path=DEFAULT_SETTINGS_PATH,
            web_dir=web_dir,
            settings=settings,
            logger=logger,
            state_factory=_state_factory,
            sync_fn=_sync_state,
            http_port_override=http_port_override,
            settings_path=settings_path,
            action_policy=action_policy,
        )
        self.sip_port_target = sip_port_override if sip_port_override is not None else service_port(self.settings, "sip", 5060)
        self.tftp_port_target = tftp_port_override if tftp_port_override is not None else service_port(self.settings, "tftp", 69)
        self.sip_port = self.sip_port_target
        self.tftp_port = self.tftp_port_target
        limits = self.settings.get("limits", {})
        self.udp_limiter = UdpRateLimiter(
            max_pps_per_ip=int(limits.get("udp_max_pps", 15)),
            max_reply_bytes=int(limits.get("udp_max_reply_bytes", 1024)),
        )

    def _extra_render_values(self, state: VoipState) -> dict[str, str]:
        return {
            "EXTENSION": state.extension,
            "SIP_PROXY": state.sip_proxy,
            "CODEC": state.codec,
            "LINE_STATUS": state.line_status,
        }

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
        state: VoipState,
    ) -> bytes | None:
        if method == "GET" and path == "/sip":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("sip.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/sip":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            ext = sanitize_text((form.get("extension") or [state.extension])[0], 16)
            proxy = sanitize_text((form.get("sip_proxy") or [state.sip_proxy])[0], 64)
            codec = sanitize_text((form.get("codec") or [state.codec])[0], 16)
            if ext:
                state.extension = ext
            if proxy:
                state.sip_proxy = proxy
            if codec in ("G.722", "PCMU", "PCMA", "Opus"):
                state.codec = codec
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"ext={state.extension};proxy={state.sip_proxy};codec={state.codec}",
            )
            notice = '<div class="ok">SIP account settings saved.</div>'
            return http_response(200, "OK", self._render("sip.html", state, {"NOTICE_BLOCK": notice}), server_header=self.http_server_header)
        return None

    # --- SIP/2.0 (5060/udp) ---
    def _process_sip_datagram(self, src_ip: str, src_port: int, data: bytes) -> bytes | None:
        if len(data) < 16 or len(data) > 2048 or not self.udp_limiter.allow(src_ip):
            return None
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cid = uuid.uuid4().hex[:12]
        if time.monotonic() < state.reboot_until or act == "quarantine":
            return None

        text = data.decode("latin-1", errors="replace")
        lines = text.splitlines()
        if not lines:
            return None
        first_parts = lines[0].split()
        if len(first_parts) < 3 or "SIP/2.0" not in lines[0]:
            return None
        sip_method = first_parts[0].upper()

        hdrs: dict[str, str] = {}
        for ln in lines[1:20]:
            if ":" in ln:
                k, _, v = ln.partition(":")
                hdrs[k.strip().lower()] = sanitize_text(v.strip(), 120)

        via = hdrs.get("via", f"SIP/2.0/UDP {src_ip}:{src_port}")
        frm = hdrs.get("from", f"<sip:{state.extension}@{state.sip_proxy}>")
        to = hdrs.get("to", f"<sip:{state.extension}@{state.sip_proxy}>")
        call_id = hdrs.get("call-id", cid)
        cseq = hdrs.get("cseq", f"1 {sip_method}")
        ua_str = f"{s.get('vendor')} {s.get('model')}/{s.get('firmware')}"

        if sip_method == "REGISTER":
            if act in ("deny_auth", "read_only"):
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.sip_port, transport="udp", protocol="sip", connection_id=cid, event_type="auth_attempt", outcome="failure", command="SIP REGISTER", details=f"policy={act}")
                status_line = "SIP/2.0 403 Forbidden"
            else:
                m_ext = re.search(r"sip:([0-9A-Za-z_.-]+)@", to)
                if m_ext:
                    state.extension = m_ext.group(1)[:16]
                state.line_status = "Registered"
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.sip_port, transport="udp", protocol="sip", connection_id=cid, event_type="auth_attempt", outcome="success", command=f"SIP REGISTER ext={state.extension}")
                status_line = "SIP/2.0 200 OK"
        elif sip_method == "OPTIONS":
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.sip_port, transport="udp", protocol="sip", connection_id=cid, event_type="read", outcome="success", command="SIP OPTIONS")
            status_line = "SIP/2.0 200 OK"
        elif sip_method == "INVITE":
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.sip_port, transport="udp", protocol="sip", connection_id=cid, event_type="command", outcome="failure", command="SIP INVITE")
            status_line = "SIP/2.0 486 Busy Here"
        else:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.sip_port, transport="udp", protocol="sip", connection_id=cid, event_type="read", outcome="success", command=f"SIP {sip_method}")
            status_line = "SIP/2.0 405 Method Not Allowed"

        resp = (
            f"{status_line}\r\n"
            f"Via: {via}\r\n"
            f"From: {frm}\r\n"
            f"To: {to}\r\n"
            f"Call-ID: {call_id}\r\n"
            f"CSeq: {cseq}\r\n"
            f"Server: {ua_str}\r\n"
            "Allow: OPTIONS, REGISTER, INVITE\r\n"
            "Content-Length: 0\r\n\r\n"
        ).encode("ascii", errors="replace")
        return self.udp_limiter.cap_reply(resp)

    # --- TFTP (69/udp) ---
    def _process_tftp_datagram(self, src_ip: str, src_port: int, data: bytes) -> bytes | None:
        if len(data) < 4 or len(data) > 516 or not self.udp_limiter.allow(src_ip):
            return None
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cid = uuid.uuid4().hex[:12]
        if time.monotonic() < state.reboot_until or act == "quarantine":
            return None

        opcode = struct.unpack(">H", data[:2])[0]
        parts = data[2:].split(b"\x00", 2)
        fname = sanitize_text(parts[0].decode("ascii", errors="replace"), 80)
        if opcode == 2:  # WRQ
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.tftp_port, transport="udp", protocol="tftp", connection_id=cid, event_type="write", outcome="failure", command=f"TFTP WRQ {fname}", path=fname, details="policy=read_only" if act == "read_only" else "write_denied")
            err = b"Write access denied"
            return self.udp_limiter.cap_reply(struct.pack(">HH", 5, 2) + err + b"\x00")
        if opcode != 1:
            return None
        if ".." in fname or "/" in fname or "\\" in fname:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.tftp_port, transport="udp", protocol="tftp", connection_id=cid, event_type="read", outcome="failure", command=f"TFTP RRQ {fname}", path=fname, details="path_rejected")
            return self.udp_limiter.cap_reply(struct.pack(">HH", 5, 2) + b"Access violation\x00")

        catalog = {
            "cl410.cfg": f"# {s.get('vendor')} {s.get('model')} FW {s.get('firmware')}\nextension={state.extension}\nsip_proxy={state.sip_proxy}\ncodec={state.codec}\n",
            f"{state.hostname}.cfg": f"hostname={state.hostname}\nextension={state.extension}\nsip_proxy={state.sip_proxy}\n",
            "dialplan.xml": "<dialplan><rule prefix=\"9\" strip=\"1\"/></dialplan>\n",
        }
        if fname in catalog:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.tftp_port, transport="udp", protocol="tftp", connection_id=cid, event_type="read", outcome="success", command=f"TFTP RRQ {fname}", path=fname)
            body = catalog[fname].encode("utf-8")[:400]
            return self.udp_limiter.cap_reply(struct.pack(">HH", 3, 1) + body)
        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.tftp_port, transport="udp", protocol="tftp", connection_id=cid, event_type="read", outcome="failure", command=f"TFTP RRQ {fname}", path=fname)
        return self.udp_limiter.cap_reply(struct.pack(">HH", 5, 1) + b"File not found\x00")

    async def _start_extra_services(self, bind_host: str) -> None:
        loop = asyncio.get_running_loop()
        sip_udp, _ = await loop.create_datagram_endpoint(lambda: _SipUdpProtocol(self), local_addr=(bind_host, self.sip_port_target))
        self.sip_port = int(sip_udp.get_extra_info("sockname")[1])
        self._udp_transports.append(sip_udp)  # type: ignore[arg-type]

        tftp_udp, _ = await loop.create_datagram_endpoint(lambda: _TftpUdpProtocol(self), local_addr=(bind_host, self.tftp_port_target))
        self.tftp_port = int(tftp_udp.get_extra_info("sockname")[1])
        self._udp_transports.append(tftp_udp)  # type: ignore[arg-type]


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="voip-phone",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = VoipPhoneDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
