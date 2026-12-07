"""Bounded BACnet/IP (47808/udp) and HTTP (80/tcp) handler for air-handler."""

from __future__ import annotations

import asyncio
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
class HvacState(BaseAttackerState):
    hostname: str = "ahu-roof-01"
    device_instance: int = 3001
    supply_temp_c: float = 18.5
    setpoint_c: float = 21.0
    fan_speed_pct: int = 65
    damper_pct: int = 40
    unit_mode: str = "AUTO"


def _state_factory(settings: dict[str, Any], boot: float) -> HvacState:
    h = settings.get("hvac", {})
    return HvacState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "ahu-roof-01")),
        device_instance=int(h.get("device_instance", 3001)),
        supply_temp_c=float(h.get("supply_temp_c", 18.5)),
        setpoint_c=float(h.get("setpoint_c", 21.0)),
        fan_speed_pct=int(h.get("fan_speed_pct", 65)),
        damper_pct=int(h.get("damper_pct", 40)),
        unit_mode=str(h.get("unit_mode", "AUTO")).upper(),
    )


def _sync_state(state: HvacState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


def _bacnet_app_real(val: float) -> bytes:
    return b"\x44" + struct.pack(">f", float(val))


def _bacnet_app_str(text: str) -> bytes:
    raw = text.encode("utf-8", errors="replace")[:64]
    hdr = bytes([0x70 | min(len(raw) + 1, 4)]) if len(raw) + 1 < 5 else bytes([0x75, len(raw) + 1])
    return hdr + b"\x00" + raw


def _bacnet_obj_id(obj_type: int, instance: int, ctx_tag: int) -> bytes:
    val = ((obj_type & 0x3FF) << 22) | (instance & 0x3FFFFF)
    return bytes([(ctx_tag << 4) | 0x0C]) + struct.pack(">I", val)


class _BacnetUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "AirHandlerDevice") -> None:
        self.device = device
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        reply = self.device._process_bacnet_datagram(addr[0], addr[1], data)
        if reply:
            self.transport.sendto(reply, addr)


class AirHandlerDevice(SharedHttpDevice):
    """Async BACnet/IP (47808/udp) + HTTP (80/tcp) HVAC controller with per-IP state."""

    cookie_name = "AHU_SID"
    http_server_header = "Northwind-HVAC/3.1"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        bacnet_port_override: int | None = None,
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
        self.bacnet_port_target = (
            bacnet_port_override if bacnet_port_override is not None else service_port(self.settings, "bacnet", 47808)
        )
        self.bacnet_port = self.bacnet_port_target
        limits = self.settings.get("limits", {})
        self.udp_limiter = UdpRateLimiter(
            max_pps_per_ip=int(limits.get("udp_max_pps", 15)),
            max_reply_bytes=int(limits.get("udp_max_reply_bytes", 1024)),
        )

    def _extra_render_values(self, state: HvacState) -> dict[str, str]:
        return {
            "DEV_INSTANCE": str(state.device_instance),
            "UNIT_MODE": state.unit_mode,
            "MODE_AUTO": "selected" if state.unit_mode == "AUTO" else "",
            "MODE_COOL": "selected" if state.unit_mode == "COOL" else "",
            "MODE_OFF": "selected" if state.unit_mode == "OFF" else "",
            "SUPPLY_TEMP": f"{state.supply_temp_c:.1f}",
            "SETPOINT_C": f"{state.setpoint_c:.1f}",
            "FAN_PCT": str(state.fan_speed_pct),
            "DAMPER_PCT": str(state.damper_pct),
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
        state: HvacState,
    ) -> bytes | None:
        if method == "GET" and path == "/control":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("control.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/control":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            mode = (form.get("unit_mode") or [state.unit_mode])[0].strip().upper()
            state.unit_mode = mode if mode in ("AUTO", "COOL", "OFF") else state.unit_mode
            try:
                sp = float((form.get("setpoint_c") or [str(state.setpoint_c)])[0])
                state.setpoint_c = max(10.0, min(35.0, round(sp, 1)))
            except ValueError:
                pass
            fan = (form.get("fan_speed_pct") or [""])[0].strip()
            if fan.isdigit():
                state.fan_speed_pct = max(0, min(100, int(fan)))
            dmp = (form.get("damper_pct") or [""])[0].strip()
            if dmp.isdigit():
                state.damper_pct = max(0, min(100, int(dmp)))
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"mode={state.unit_mode};setpoint={state.setpoint_c};fan={state.fan_speed_pct};damper={state.damper_pct}",
            )
            notice = '<div class="ok">HVAC control setpoints updated.</div>'
            return http_response(
                200, "OK", self._render("control.html", state, {"NOTICE_BLOCK": notice}),
                server_header=self.http_server_header,
            )
        return None

    def _wrap_bvlc(self, apdu: bytes) -> bytes:
        npdu = b"\x01\x00"
        total = 4 + len(npdu) + len(apdu)
        return struct.pack(">BBH", 0x81, 0x0A, total) + npdu + apdu

    def _process_bacnet_datagram(self, src_ip: str, src_port: int, data: bytes) -> bytes | None:
        if len(data) < 7 or len(data) > 2048 or not self.udp_limiter.allow(src_ip):
            return None
        if data[0] != 0x81:
            return None

        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cid = uuid.uuid4().hex[:12]

        if time.monotonic() < state.reboot_until or act == "quarantine":
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.bacnet_port,
                transport="udp", protocol="bacnet", connection_id=cid,
                event_type="command", outcome="failure", details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            return None

        # Skip BVLC (4 bytes) + minimal NPDU (2 bytes when control == 0x00)
        npdu_off = 4
        if npdu_off + 2 > len(data):
            return None
        apdu_off = npdu_off + 2
        apdu = data[apdu_off:]
        if len(apdu) < 2:
            return None

        pdu_type = apdu[0] & 0xF0
        if pdu_type == 0x10 and apdu[1] == 0x08:  # Unconfirmed Who-Is
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.bacnet_port,
                transport="udp", protocol="bacnet", connection_id=cid,
                event_type="read", outcome="success", command="Who-Is",
            )
            iam = (
                b"\x10\x00"
                + b"\xc4" + struct.pack(">I", ((8 & 0x3FF) << 22) | (state.device_instance & 0x3FFFFF))
                + b"\x22\x01\xe0"  # max-apdu=480
                + b"\x91\x03"      # no-segmentation
                + b"\x22\x03\xae"  # invented vendor-id=942
            )
            return self.udp_limiter.cap_reply(self._wrap_bvlc(iam))

        if pdu_type == 0x00 and len(apdu) >= 4:  # Confirmed-Request
            invoke_id = apdu[2]
            service = apdu[3]
            svc_body = apdu[4:]

            # Extract context-tagged object identifier if present (tag 0x0C)
            obj_type, obj_inst = 8, state.device_instance
            if len(svc_body) >= 5 and svc_body[0] == 0x0C:
                raw_obj = struct.unpack(">I", svc_body[1:5])[0]
                obj_type = (raw_obj >> 22) & 0x3FF
                obj_inst = raw_obj & 0x3FFFFF

            if service == 0x0C:  # ReadProperty
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.bacnet_port,
                    transport="udp", protocol="bacnet", connection_id=cid,
                    event_type="read", outcome="success", command=f"ReadProperty obj={obj_type}:{obj_inst}",
                )
                if obj_type == 2 and obj_inst == 1:  # Analog Value 1 -> setpoint_c
                    val_enc = _bacnet_app_real(state.setpoint_c)
                elif obj_type == 2 and obj_inst == 2:  # Analog Value 2 -> fan_speed_pct
                    val_enc = _bacnet_app_real(float(state.fan_speed_pct))
                else:
                    val_enc = _bacnet_app_str(f"{s.get('vendor')} {s.get('model')} {state.hostname}")
                ack = (
                    bytes([0x30, invoke_id, 0x0C])
                    + _bacnet_obj_id(obj_type, obj_inst, 0)
                    + b"\x19\x55"
                    + b"\x3e" + val_enc + b"\x3f"
                )
                return self.udp_limiter.cap_reply(self._wrap_bvlc(ack))

            if service == 0x0F:  # WriteProperty
                if act == "read_only":
                    self.logger.emit(
                        src_ip=src_ip, src_port=src_port, dst_port=self.bacnet_port,
                        transport="udp", protocol="bacnet", connection_id=cid,
                        event_type="write", outcome="failure", command=f"WriteProperty obj={obj_type}:{obj_inst}",
                        details="policy=read_only",
                    )
                    err = bytes([0x50, invoke_id, 0x0F, 0x91, 0x02, 0x91, 0x28])  # Error: property write-access-denied
                    return self.udp_limiter.cap_reply(self._wrap_bvlc(err))

                # Look for opening tag 0x3E + real 0x44<float> inside WriteProperty payload
                idx = svc_body.find(b"\x3e\x44")
                if idx != -1 and idx + 6 <= len(svc_body):
                    new_val = struct.unpack(">f", svc_body[idx + 2 : idx + 6])[0]
                    if obj_type == 2 and obj_inst == 2:
                        state.fan_speed_pct = max(0, min(100, int(round(new_val))))
                    else:
                        state.setpoint_c = max(10.0, min(35.0, round(float(new_val), 1)))
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.bacnet_port,
                    transport="udp", protocol="bacnet", connection_id=cid,
                    event_type="write", outcome="success",
                    command=f"WriteProperty obj={obj_type}:{obj_inst} setpoint={state.setpoint_c} fan={state.fan_speed_pct}",
                )
                simple_ack = bytes([0x20, invoke_id, 0x0F])
                return self.udp_limiter.cap_reply(self._wrap_bvlc(simple_ack))

        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.bacnet_port,
            transport="udp", protocol="bacnet", connection_id=cid,
            event_type="command", outcome="failure", command=f"bacnet_pdu_0x{apdu[0]:02x}",
        )
        return None

    async def _start_extra_services(self, bind_host: str) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _BacnetUdpProtocol(self),
            local_addr=(bind_host, self.bacnet_port_target),
        )
        self.bacnet_port = int(transport.get_extra_info("sockname")[1])
        self._udp_transports.append(transport)  # type: ignore[arg-type]


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="air-handler",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = AirHandlerDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
