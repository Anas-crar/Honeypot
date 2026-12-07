"""Bounded EtherNet/IP (44818/tcp) and HTTP (80/tcp) handler for vfd-drive."""

from __future__ import annotations

import asyncio
import ipaddress
import os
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
    http_response,
    sanitize_text,
    service_port,
)
from _shared.web_device import SharedHttpDevice  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class VfdState(BaseAttackerState):
    hostname: str = "vfd-pump-01"
    freq_hz: int = 500
    max_freq_hz: int = 600
    accel_s: int = 12
    run_state: str = "RUNNING"
    dc_bus_v: int = 678


def _state_factory(settings: dict[str, Any], boot: float) -> VfdState:
    drv = settings.get("drive", {})
    return VfdState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "vfd-pump-01")),
        freq_hz=int(drv.get("freq_hz", 500)),
        max_freq_hz=int(drv.get("max_freq_hz", 600)),
        accel_s=int(drv.get("accel_s", 12)),
        run_state=str(drv.get("run_state", "RUNNING")).upper(),
        dc_bus_v=int(drv.get("dc_bus_v", 678)),
    )


def _sync_state(state: VfdState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


class VfdDriveDevice(SharedHttpDevice):
    """Async EtherNet/IP (44818/tcp) + HTTP (80/tcp) VFD drive with per-IP state."""

    cookie_name = "VFD_SID"
    http_server_header = "Kestrel-DriveWeb/5.1"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        enip_port_override: int | None = None,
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
        self.enip_port_target = enip_port_override if enip_port_override is not None else service_port(self.settings, "enip", 44818)
        self.enip_port = self.enip_port_target
        self._next_handle = 0x1001

    def _extra_render_values(self, state: VfdState) -> dict[str, str]:
        return {
            "RUN_STATE": state.run_state,
            "STATE_RUN": "selected" if state.run_state == "RUNNING" else "",
            "STATE_STOP": "selected" if state.run_state != "RUNNING" else "",
            "FREQ_HZ": f"{state.freq_hz / 10.0:.1f}",
            "MAX_FREQ_HZ": f"{state.max_freq_hz / 10.0:.1f}",
            "FREQ_RAW": str(state.freq_hz),
            "ACCEL_S": str(state.accel_s),
            "DC_BUS_V": str(state.dc_bus_v),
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
        state: VfdState,
    ) -> bytes | None:
        if method == "GET" and path == "/control":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("control.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/control":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            rs = (form.get("run_state") or [state.run_state])[0].strip().upper()
            state.run_state = "STOPPED" if rs == "STOPPED" else "RUNNING"
            freq = (form.get("freq_hz") or [""])[0].strip()
            if freq.isdigit():
                state.freq_hz = max(0, min(1200, int(freq)))
            acc = (form.get("accel_s") or [""])[0].strip()
            if acc.isdigit():
                state.accel_s = max(1, min(300, int(acc)))
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"run_state={state.run_state};freq_hz={state.freq_hz};accel_s={state.accel_s}",
            )
            notice = '<div class="ok">Drive parameters updated.</div>'
            return http_response(
                200, "OK", self._render("control.html", state, {"NOTICE_BLOCK": notice}),
                server_header=self.http_server_header,
            )
        return None

    def _enip_wrap(self, cmd: int, session_handle: int, status: int, ctx: bytes, payload: bytes) -> bytes:
        return struct.pack("<HHII8sI", cmd, len(payload), session_handle, status, ctx, 0) + payload

    def _process_enip_packet(self, src_ip: str, src_port: int, cid: str, cmd: int, sess: int, ctx: bytes, body: bytes) -> bytes:
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)

        if time.monotonic() < state.reboot_until or act == "quarantine":
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
                transport="tcp", protocol="enip", connection_id=cid,
                event_type="command", outcome="failure", command=f"enip_0x{cmd:04x}",
                details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            return self._enip_wrap(cmd, sess, 0x0001, ctx, b"")

        if cmd == 0x0063:  # ListIdentity
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
                transport="tcp", protocol="enip", connection_id=cid,
                event_type="read", outcome="success", command="ListIdentity",
            )
            prod = f"{s.get('vendor')} {s.get('model')}".encode("ascii", "replace")[:32]
            try:
                ip_bytes = ipaddress.IPv4Address(self.logger.device_ip).packed
            except ValueError:
                ip_bytes = b"\x00\x00\x00\x00"
            sockaddr = struct.pack(">hH4s8s", 2, self.enip_port, ip_bytes, b"\x00" * 8)
            item_body = (
                struct.pack("<H", 1)
                + sockaddr
                + struct.pack("<HHHBBHI", 0x0501, 0x0002, 500, 5, 1, 0x0030, 0x00088214)
                + bytes([len(prod)]) + prod + b"\x03"
            )
            cpf = struct.pack("<HHH", 1, 0x000C, len(item_body)) + item_body
            return self._enip_wrap(0x0063, sess, 0, ctx, cpf)

        if cmd == 0x0004:  # ListServices
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
                transport="tcp", protocol="enip", connection_id=cid,
                event_type="read", outcome="success", command="ListServices",
            )
            svc_body = struct.pack("<HH", 1, 0x0100) + b"Communications\x00\x00"
            cpf = struct.pack("<HHH", 1, 0x0100, len(svc_body)) + svc_body
            return self._enip_wrap(0x0004, sess, 0, ctx, cpf)

        if cmd == 0x0065:  # RegisterSession
            handle = self._next_handle
            self._next_handle += 1
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
                transport="tcp", protocol="enip", connection_id=cid,
                event_type="connect", outcome="success", command="RegisterSession",
            )
            return self._enip_wrap(0x0065, handle, 0, ctx, struct.pack("<HH", 1, 0))

        if cmd == 0x006F and len(body) >= 16:  # SendRRData (CIP Explicit Message)
            item_count = struct.unpack("<H", body[6:8])[0]
            pos = 8
            cip_req = b""
            for _ in range(min(4, item_count)):
                if pos + 4 > len(body):
                    break
                itype, ilen = struct.unpack("<HH", body[pos : pos + 4])
                pos += 4
                chunk = body[pos : pos + ilen]
                pos += ilen
                if itype == 0x00B2:
                    cip_req = chunk
            if len(cip_req) < 2:
                return self._enip_wrap(0x006F, sess, 0x0003, ctx, b"")
            svc = cip_req[0]
            path_words = cip_req[1]
            data_off = 2 + (path_words * 2)
            cip_payload = cip_req[data_off:] if data_off <= len(cip_req) else b""

            if svc in (0x01, 0x0E):  # GetAttributeAll / GetAttributeSingle
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
                    transport="tcp", protocol="enip", connection_id=cid,
                    event_type="read", outcome="success", command=f"cip_get_0x{svc:02x}",
                )
                run_flag = 1 if state.run_state == "RUNNING" else 0
                cip_resp = bytes([svc | 0x80, 0x00, 0x00, 0x00]) + struct.pack("<HHH", run_flag, state.freq_hz, state.accel_s)
                cpf = struct.pack("<IHHHHHH", 0, 0, 2, 0, 0, 0x00B2, len(cip_resp)) + cip_resp
                return self._enip_wrap(0x006F, sess, 0, ctx, cpf)

            if svc == 0x10:  # SetAttributeSingle
                if act == "read_only":
                    self.logger.emit(
                        src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
                        transport="tcp", protocol="enip", connection_id=cid,
                        event_type="write", outcome="failure", command="cip_set_attribute", details="policy=read_only",
                    )
                    cip_resp = bytes([svc | 0x80, 0x00, 0x0E, 0x00])
                    cpf = struct.pack("<IHHHHHH", 0, 0, 2, 0, 0, 0x00B2, len(cip_resp)) + cip_resp
                    return self._enip_wrap(0x006F, sess, 0, ctx, cpf)
                if len(cip_payload) >= 2:
                    new_freq = struct.unpack("<H", cip_payload[:2])[0]
                    state.freq_hz = max(0, min(1200, int(new_freq)))
                if len(cip_payload) >= 3:
                    state.run_state = "RUNNING" if cip_payload[2] else "STOPPED"
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
                    transport="tcp", protocol="enip", connection_id=cid,
                    event_type="write", outcome="success", command=f"cip_set freq={state.freq_hz} state={state.run_state}",
                )
                cip_resp = bytes([svc | 0x80, 0x00, 0x00, 0x00])
                cpf = struct.pack("<IHHHHHH", 0, 0, 2, 0, 0, 0x00B2, len(cip_resp)) + cip_resp
                return self._enip_wrap(0x006F, sess, 0, ctx, cpf)

        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
            transport="tcp", protocol="enip", connection_id=cid,
            event_type="command", outcome="failure", command=f"enip_0x{cmd:04x}",
        )
        return self._enip_wrap(cmd, sess, 0x0001, ctx, b"")

    async def _handle_enip(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = uuid.uuid4().hex[:12]
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        try:
            while True:
                await self.policy.maybe_tarpit(src_ip)
                try:
                    hdr = await asyncio.wait_for(reader.readexactly(24), timeout=self.timeout_s)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    break
                cmd, length, sess, _status, ctx, _opts = struct.unpack("<HHII8sI", hdr)
                if length > 2048:
                    break
                body = await asyncio.wait_for(reader.readexactly(length), timeout=self.timeout_s) if length else b""
                if cmd == 0x0066:  # UnregisterSession
                    break
                reply = self._process_enip_packet(src_ip, src_port, cid, cmd, sess, ctx, body)
                writer.write(reply)
                await writer.drain()
        except Exception as exc:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.enip_port,
                transport="tcp", protocol="enip", connection_id=cid,
                event_type="error", outcome="failure", details=sanitize_text(str(exc), 180),
            )
        finally:
            self.limiter.release(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _start_extra_services(self, bind_host: str) -> None:
        srv = await asyncio.start_server(self._handle_enip, bind_host, self.enip_port_target)
        self.enip_port = int(srv.sockets[0].getsockname()[1])
        self._extra_servers.append(srv)


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="vfd-drive",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = VfdDriveDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
