"""Bounded CoAP (5683/udp), Modbus/TCP (502/tcp), and HTTP (80/tcp) handler for building-controller."""

from __future__ import annotations

import asyncio
import json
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
class BmsState(BaseAttackerState):
    hostname: str = "bms-ctrl-01"
    zone_temp_c: float = 22.0
    lighting_pct: int = 80
    hvac_enable: bool = True
    chiller_lock: bool = False


def _state_factory(settings: dict[str, Any], boot: float) -> BmsState:
    bms = settings.get("bms", {})
    return BmsState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "bms-ctrl-01")),
        zone_temp_c=float(bms.get("zone_temp_c", 22.0)),
        lighting_pct=int(bms.get("lighting_pct", 80)),
        hvac_enable=bool(bms.get("hvac_enable", True)),
        chiller_lock=bool(bms.get("chiller_lock", False)),
    )


def _sync_state(state: BmsState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


def _parse_coap(data: bytes) -> tuple[int, int, bytes, int, str, bytes]:
    if len(data) < 4:
        raise ValueError("short CoAP packet")
    ver = (data[0] >> 6) & 0x03
    if ver != 1:
        raise ValueError("unsupported CoAP version")
    msg_type = (data[0] >> 4) & 0x03
    tkl = data[0] & 0x0F
    if tkl > 8 or 4 + tkl > len(data):
        raise ValueError("invalid CoAP token length")
    code = data[1]
    msg_id = struct.unpack(">H", data[2:4])[0]
    token = data[4 : 4 + tkl]
    pos = 4 + tkl
    opt_num = 0
    uri_parts: list[str] = []
    payload = b""
    while pos < len(data):
        byte = data[pos]
        pos += 1
        if byte == 0xFF:
            payload = data[pos:]
            break
        delta = (byte >> 4) & 0x0F
        olen = byte & 0x0F
        if delta == 13:
            delta = data[pos] + 13
            pos += 1
        elif delta == 14:
            delta = struct.unpack(">H", data[pos : pos + 2])[0] + 269
            pos += 2
        if olen == 13:
            olen = data[pos] + 13
            pos += 1
        elif olen == 14:
            olen = struct.unpack(">H", data[pos : pos + 2])[0] + 269
            pos += 2
        opt_num += delta
        if pos + olen > len(data):
            raise ValueError("truncated CoAP option")
        oval = data[pos : pos + olen]
        pos += olen
        if opt_num == 11:  # Uri-Path
            uri_parts.append(oval.decode("utf-8", errors="replace"))
    path = "/" + "/".join(uri_parts) if uri_parts else "/"
    return msg_type, code, token, msg_id, path, payload


def _build_coap_response(msg_type: int, code: int, token: bytes, msg_id: int, payload: bytes = b"") -> bytes:
    resp_type = 2 if msg_type == 0 else 1  # ACK for CON, NON for NON
    hdr = bytes([(1 << 6) | (resp_type << 4) | len(token), code]) + struct.pack(">H", msg_id) + token
    if not payload:
        return hdr
    return hdr + b"\xff" + payload


class _CoapUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "BuildingControllerDevice") -> None:
        self.device = device
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        reply = self.device._process_coap_datagram(addr[0], addr[1], data)
        if reply:
            self.transport.sendto(reply, addr)


class BuildingControllerDevice(SharedHttpDevice):
    """Async CoAP (5683/udp) + Modbus/TCP (502/tcp) + HTTP (80/tcp) BMS controller."""

    cookie_name = "BMS_SID"
    http_server_header = "Strata-BMS/2.4"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        coap_port_override: int | None = None,
        modbus_port_override: int | None = None,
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
        self.coap_port_target = coap_port_override if coap_port_override is not None else service_port(self.settings, "coap", 5683)
        self.modbus_port_target = modbus_port_override if modbus_port_override is not None else service_port(self.settings, "modbus", 502)
        self.coap_port = self.coap_port_target
        self.modbus_port = self.modbus_port_target
        limits = self.settings.get("limits", {})
        self.udp_limiter = UdpRateLimiter(
            max_pps_per_ip=int(limits.get("udp_max_pps", 15)),
            max_reply_bytes=int(limits.get("udp_max_reply_bytes", 1024)),
        )

    def _extra_render_values(self, state: BmsState) -> dict[str, str]:
        return {
            "ZONE_TEMP": f"{state.zone_temp_c:.1f}",
            "LIGHTING_PCT": str(state.lighting_pct),
            "HVAC_ENABLE": "Enabled" if state.hvac_enable else "Disabled",
            "CHILLER_LOCK": "Locked" if state.chiller_lock else "Unlocked",
            "HVAC_ON": "selected" if state.hvac_enable else "",
            "HVAC_OFF": "selected" if not state.hvac_enable else "",
            "CHILL_ON": "selected" if state.chiller_lock else "",
            "CHILL_OFF": "selected" if not state.chiller_lock else "",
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
        state: BmsState,
    ) -> bytes | None:
        if method == "GET" and path == "/control":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("control.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/control":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            try:
                zt = float((form.get("zone_temp_c") or [str(state.zone_temp_c)])[0])
                state.zone_temp_c = max(10.0, min(35.0, round(zt, 1)))
            except ValueError:
                pass
            lp = (form.get("lighting_pct") or [""])[0].strip()
            if lp.isdigit():
                state.lighting_pct = max(0, min(100, int(lp)))
            hv = (form.get("hvac_enable") or [""])[0].strip()
            if hv in ("0", "1"):
                state.hvac_enable = hv == "1"
            cl = (form.get("chiller_lock") or [""])[0].strip()
            if cl in ("0", "1"):
                state.chiller_lock = cl == "1"
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"temp={state.zone_temp_c};light={state.lighting_pct};hvac={state.hvac_enable};chiller={state.chiller_lock}",
            )
            notice = '<div class="ok">Zone control settings saved.</div>'
            return http_response(
                200, "OK", self._render("control.html", state, {"NOTICE_BLOCK": notice}),
                server_header=self.http_server_header,
            )
        return None

    # --- CoAP (5683/udp) ---
    def _process_coap_datagram(self, src_ip: str, src_port: int, data: bytes) -> bytes | None:
        if len(data) > 2048 or not self.udp_limiter.allow(src_ip):
            return None
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cid = uuid.uuid4().hex[:12]

        if time.monotonic() < state.reboot_until or act == "quarantine":
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.coap_port,
                transport="udp", protocol="coap", connection_id=cid,
                event_type="command", outcome="failure", details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            return None

        try:
            mtype, code, token, msg_id, path, payload = _parse_coap(data)
        except Exception as exc:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.coap_port,
                transport="udp", protocol="coap", connection_id=cid,
                event_type="error", outcome="failure", details=sanitize_text(str(exc), 180),
            )
            return None

        if code == 1:  # GET
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.coap_port,
                transport="udp", protocol="coap", connection_id=cid,
                event_type="read", outcome="success", method="GET", path=path,
            )
            if path == "/.well-known/core":
                body = b'</status>;rt="bms.status",</control>;rt="bms.control"'
                return self.udp_limiter.cap_reply(_build_coap_response(mtype, 0x45, token, msg_id, body))
            if path == "/status":
                obj = {
                    "vendor": s.get("vendor"),
                    "model": s.get("model"),
                    "serial": s.get("serial"),
                    "hostname": state.hostname,
                    "zone_temp_c": state.zone_temp_c,
                    "lighting_pct": state.lighting_pct,
                    "hvac_enable": state.hvac_enable,
                    "chiller_lock": state.chiller_lock,
                }
                return self.udp_limiter.cap_reply(
                    _build_coap_response(mtype, 0x45, token, msg_id, json.dumps(obj).encode("utf-8"))
                )
            return self.udp_limiter.cap_reply(_build_coap_response(mtype, 0x84, token, msg_id, b"Not Found"))

        if code in (2, 3) and path == "/control":  # POST / PUT
            if act == "read_only":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.coap_port,
                    transport="udp", protocol="coap", connection_id=cid,
                    event_type="write", outcome="failure", method="PUT" if code == 3 else "POST", path=path,
                    details="policy=read_only",
                )
                return self.udp_limiter.cap_reply(_build_coap_response(mtype, 0x83, token, msg_id, b"Read-Only Mode"))
            text = payload.decode("utf-8", errors="replace").strip()
            updates: dict[str, Any] = {}
            if text.startswith("{"):
                try:
                    loaded = json.loads(text)
                    if isinstance(loaded, dict):
                        updates = loaded
                except Exception:
                    pass
            else:
                updates = {k: v[0] for k, v in urllib.parse.parse_qs(text).items() if v}
            if "zone_temp_c" in updates:
                try:
                    state.zone_temp_c = max(10.0, min(35.0, round(float(updates["zone_temp_c"]), 1)))
                except Exception:
                    pass
            if "lighting_pct" in updates:
                try:
                    state.lighting_pct = max(0, min(100, int(updates["lighting_pct"])))
                except Exception:
                    pass
            if "hvac_enable" in updates:
                state.hvac_enable = str(updates["hvac_enable"]).lower() in ("1", "true", "on")
            if "chiller_lock" in updates:
                state.chiller_lock = str(updates["chiller_lock"]).lower() in ("1", "true", "on")
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.coap_port,
                transport="udp", protocol="coap", connection_id=cid,
                event_type="write", outcome="success", method="PUT" if code == 3 else "POST", path=path,
                command=sanitize_text(text, 120),
            )
            return self.udp_limiter.cap_reply(_build_coap_response(mtype, 0x44, token, msg_id, b"Updated"))

        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.coap_port,
            transport="udp", protocol="coap", connection_id=cid,
            event_type="command", outcome="failure", path=path,
        )
        return self.udp_limiter.cap_reply(_build_coap_response(mtype, 0x80, token, msg_id, b"Bad Request"))

    # --- Modbus/TCP (502/tcp) ---
    def _mbap(self, tx: int, uid: int, pdu: bytes) -> bytes:
        return struct.pack(">HHHB", tx, 0, len(pdu) + 1, uid) + pdu

    def _process_modbus(self, src_ip: str, src_port: int, cid: str, tx: int, uid: int, pdu: bytes) -> bytes:
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        fc = pdu[0]
        if time.monotonic() < state.reboot_until or act == "quarantine":
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port,
                transport="tcp", protocol="modbus", connection_id=cid,
                event_type="command", outcome="failure", command=f"fc{fc}",
                details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            return self._mbap(tx, uid, struct.pack(">BB", fc | 0x80, 0x06))

        regs = [1 if state.hvac_enable else 0, state.lighting_pct, int(round(state.zone_temp_c * 10))]
        coils = [state.hvac_enable, state.chiller_lock]

        if fc == 3 and len(pdu) >= 5:
            addr, cnt = struct.unpack(">HH", pdu[1:5])
            cnt = max(1, min(8, cnt))
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port,
                transport="tcp", protocol="modbus", connection_id=cid,
                event_type="read", outcome="success", command=f"fc3 addr={addr} count={cnt}",
            )
            vals = [regs[(addr + i) % len(regs)] for i in range(cnt)]
            return self._mbap(tx, uid, struct.pack(">BB", fc, len(vals) * 2) + b"".join(struct.pack(">H", v) for v in vals))

        if fc == 1 and len(pdu) >= 5:
            addr, cnt = struct.unpack(">HH", pdu[1:5])
            cnt = max(1, min(8, cnt))
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port,
                transport="tcp", protocol="modbus", connection_id=cid,
                event_type="read", outcome="success", command=f"fc1 addr={addr} count={cnt}",
            )
            bits = 0
            for i in range(cnt):
                if coils[(addr + i) % len(coils)]:
                    bits |= 1 << i
            return self._mbap(tx, uid, struct.pack(">BBB", fc, 1, bits))

        if fc in (5, 6) and len(pdu) >= 5:
            addr, val = struct.unpack(">HH", pdu[1:5])
            if act == "read_only":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port,
                    transport="tcp", protocol="modbus", connection_id=cid,
                    event_type="write", outcome="failure", command=f"fc{fc} addr={addr} val={val}", details="policy=read_only",
                )
                return self._mbap(tx, uid, struct.pack(">BB", fc | 0x80, 0x04))
            if fc == 5:
                if addr % 2 == 0:
                    state.hvac_enable = val == 0xFF00
                else:
                    state.chiller_lock = val == 0xFF00
            else:
                idx = addr % 3
                if idx == 0:
                    state.hvac_enable = bool(val)
                elif idx == 1:
                    state.lighting_pct = max(0, min(100, val))
                else:
                    state.zone_temp_c = max(10.0, min(35.0, round(val / 10.0, 1)))
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port,
                transport="tcp", protocol="modbus", connection_id=cid,
                event_type="write", outcome="success", command=f"fc{fc} addr={addr} val={val}",
            )
            return self._mbap(tx, uid, pdu[:5])

        return self._mbap(tx, uid, struct.pack(">BB", fc | 0x80, 0x01))

    async def _handle_modbus(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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
                    hdr = await asyncio.wait_for(reader.readexactly(7), timeout=self.timeout_s)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    break
                tx, proto, length, uid = struct.unpack(">HHHB", hdr)
                if proto != 0 or length < 2 or length > 260:
                    break
                pdu = await asyncio.wait_for(reader.readexactly(length - 1), timeout=self.timeout_s)
                writer.write(self._process_modbus(src_ip, src_port, cid, tx, uid, pdu))
                await writer.drain()
        except Exception as exc:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port,
                transport="tcp", protocol="modbus", connection_id=cid,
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
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _CoapUdpProtocol(self),
            local_addr=(bind_host, self.coap_port_target),
        )
        self.coap_port = int(transport.get_extra_info("sockname")[1])
        self._udp_transports.append(transport)  # type: ignore[arg-type]

        mb_srv = await asyncio.start_server(self._handle_modbus, bind_host, self.modbus_port_target)
        self.modbus_port = int(mb_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(mb_srv)


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="building-controller",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = BuildingControllerDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
