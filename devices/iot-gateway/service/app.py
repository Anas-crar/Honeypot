"""Bounded HTTP (80), MQTT (1883), Modbus (502), and CoAP (5683/udp) handler for iot-gateway."""

from __future__ import annotations

import asyncio
import hmac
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
from _shared.protocols import build_coap, modbus_exception, parse_coap  # noqa: E402
from _shared.web_device import SharedHttpDevice  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class GatewayState(BaseAttackerState):
    hostname: str = "gw-field-01"
    temp_c_tenths: int = 242
    humidity_pct: int = 48
    relay_enabled: bool = True
    paired_nodes: int = 6
    last_topic: str = "field/zone1/telemetry"


def _state_factory(settings: dict[str, Any], boot: float) -> GatewayState:
    gw = settings.get("gateway", {})
    return GatewayState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "gw-field-01")),
        temp_c_tenths=int(gw.get("temp_c_tenths", 242)),
        humidity_pct=int(gw.get("humidity_pct", 48)),
        relay_enabled=bool(gw.get("relay_enabled", True)),
        paired_nodes=int(gw.get("paired_nodes", 6)),
    )


def _sync_state(state: GatewayState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


def _decode_mqtt_rem_len(buf: bytes, pos: int) -> tuple[int, int]:
    mult = 1
    val = 0
    for _ in range(4):
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) * mult
        if not (b & 0x80):
            return val, pos
        mult *= 128
    raise ValueError("Malformed MQTT remaining length")


def _read_mqtt_str(buf: bytes, pos: int) -> tuple[str, int]:
    if pos + 2 > len(buf):
        raise ValueError("Short MQTT string")
    ln = struct.unpack(">H", buf[pos : pos + 2])[0]
    pos += 2
    if pos + ln > len(buf):
        raise ValueError("Truncated MQTT string")
    return buf[pos : pos + ln].decode("utf-8", errors="replace"), pos + ln


class _CoapUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "IotGatewayDevice") -> None:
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


class IotGatewayDevice(SharedHttpDevice):
    """Async HTTP + MQTT + Modbus TCP + CoAP UDP industrial IoT gateway."""

    cookie_name = "GW_SID"
    http_server_header = "Canopy-GW/2.9"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        mqtt_port_override: int | None = None,
        modbus_port_override: int | None = None,
        coap_port_override: int | None = None,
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
        self.mqtt_port_target = mqtt_port_override if mqtt_port_override is not None else service_port(self.settings, "mqtt", 1883)
        self.modbus_port_target = modbus_port_override if modbus_port_override is not None else service_port(self.settings, "modbus", 502)
        self.coap_port_target = coap_port_override if coap_port_override is not None else service_port(self.settings, "coap", 5683)
        self.mqtt_port = self.mqtt_port_target
        self.modbus_port = self.modbus_port_target
        self.coap_port = self.coap_port_target
        limits = self.settings.get("limits", {})
        self.udp_limiter = UdpRateLimiter(
            max_pps_per_ip=int(limits.get("udp_max_pps", 15)),
            max_reply_bytes=int(limits.get("udp_max_reply_bytes", 1024)),
        )

    def _extra_render_values(self, state: GatewayState) -> dict[str, str]:
        return {
            "BROKER_ID": str(self.settings.get("gateway", {}).get("broker_id", "canopy-gw-01")),
            "TEMP_C": f"{state.temp_c_tenths / 10:.1f}",
            "HUMIDITY": str(state.humidity_pct),
            "RELAY_STATUS": "Enabled" if state.relay_enabled else "Disabled",
            "REL_ON": "selected" if state.relay_enabled else "",
            "REL_OFF": "selected" if not state.relay_enabled else "",
            "PAIRED_NODES": str(state.paired_nodes),
            "LAST_TOPIC": state.last_topic,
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
        state: GatewayState,
    ) -> bytes | None:
        if method == "GET" and path == "/nodes":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("nodes.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/nodes":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            rel = (form.get("relay_enabled") or [""])[0].strip()
            if rel in ("0", "1"):
                state.relay_enabled = rel == "1"
            hm = (form.get("humidity_pct") or [""])[0].strip()
            if hm.isdigit():
                state.humidity_pct = max(0, min(100, int(hm)))
            try:
                tc = float((form.get("temp_c") or [f"{state.temp_c_tenths / 10:.1f}"])[0])
                state.temp_c_tenths = max(-200, min(850, int(round(tc * 10))))
            except ValueError:
                pass
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"relay={state.relay_enabled};temp_c={state.temp_c_tenths/10:.1f};humidity={state.humidity_pct}",
            )
            notice = '<div class="ok">Field node relay and telemetry targets updated.</div>'
            return http_response(200, "OK", self._render("nodes.html", state, {"NOTICE_BLOCK": notice}), server_header=self.http_server_header)
        return None

    # --- MQTT 3.1.1 (1883/tcp) ---
    async def _handle_mqtt(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = f"mqtt-{uuid.uuid4().hex[:12]}"
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.mqtt_port,
            transport="tcp", protocol="mqtt", connection_id=cid, event_type="connect", outcome="success",
        )
        try:
            for _ in range(32):
                try:
                    first = await asyncio.wait_for(reader.readexactly(2), timeout=self.timeout_s)
                except asyncio.IncompleteReadError:
                    break
                pkt_type = (first[0] >> 4) & 0x0F
                pkt_flags = first[0] & 0x0F
                # Decode up to 4 remaining-length bytes incrementally.
                rem_bytes = bytearray([first[1]])
                while rem_bytes[-1] & 0x80 and len(rem_bytes) < 4:
                    rem_bytes.extend(await asyncio.wait_for(reader.readexactly(1), timeout=self.timeout_s))
                rem_len, _ = _decode_mqtt_rem_len(bytes(rem_bytes), 0)
                if rem_len > 4096:
                    break
                body = await asyncio.wait_for(reader.readexactly(rem_len), timeout=self.timeout_s) if rem_len else b""

                s = self._refresh_settings()
                self.policy.sync_reset(self.states, self._sessions.clear)
                state = self.states.get(src_ip, s, self._boot_monotonic)
                act = await self.policy.maybe_tarpit(src_ip)
                if time.monotonic() < state.reboot_until or act == "quarantine":
                    if pkt_type == 1:
                        writer.write(b"\x20\x02\x00\x03")  # CONNACK server unavailable
                        await writer.drain()
                    break

                if pkt_type == 1:  # CONNECT
                    pos = 0
                    _, pos = _read_mqtt_str(body, pos)  # protocol name
                    if pos + 4 > len(body):
                        break
                    conn_flags = body[pos + 1]
                    pos += 4
                    client_id, pos = _read_mqtt_str(body, pos)
                    if conn_flags & 0x04:  # will topic & message
                        _, pos = _read_mqtt_str(body, pos)
                        _, pos = _read_mqtt_str(body, pos)
                    uname = ""
                    pwd = ""
                    if conn_flags & 0x80:
                        uname, pos = _read_mqtt_str(body, pos)
                    if conn_flags & 0x40:
                        pwd, pos = _read_mqtt_str(body, pos)
                    eu, ep = self._effective_credentials()
                    if act == "deny_auth" and (uname or pwd):
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.mqtt_port, transport="tcp", protocol="mqtt", connection_id=cid, event_type="auth_attempt", outcome="failure", username=uname, password=pwd, details="policy=deny_auth")
                        writer.write(b"\x20\x02\x00\x05")
                        await writer.drain()
                        break
                    if (conn_flags & 0x80) and not (hmac.compare_digest(uname, eu) and hmac.compare_digest(pwd, ep)):
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.mqtt_port, transport="tcp", protocol="mqtt", connection_id=cid, event_type="auth_attempt", outcome="failure", username=uname, password=pwd)
                        writer.write(b"\x20\x02\x00\x04")
                        await writer.drain()
                        break
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.mqtt_port, transport="tcp", protocol="mqtt", connection_id=cid, event_type="auth_attempt" if uname else "connect", outcome="success", username=uname or None, command=f"CONNECT {sanitize_text(client_id, 48)}")
                    writer.write(b"\x20\x02\x00\x00")
                    await writer.drain()
                elif pkt_type == 3:  # PUBLISH
                    topic, pos = _read_mqtt_str(body, 0)
                    qos = (pkt_flags >> 1) & 0x03
                    pid = None
                    if qos > 0 and pos + 2 <= len(body):
                        pid = struct.unpack(">H", body[pos : pos + 2])[0]
                        pos += 2
                    payload_txt = sanitize_text(body[pos:].decode("utf-8", errors="replace"), 120)
                    if act == "read_only":
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.mqtt_port, transport="tcp", protocol="mqtt", connection_id=cid, event_type="write", outcome="failure", command=f"PUBLISH {sanitize_text(topic, 64)}", details="policy=read_only")
                        break
                    state.last_topic = sanitize_text(topic, 64) or state.last_topic
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.mqtt_port, transport="tcp", protocol="mqtt", connection_id=cid, event_type="write", outcome="success", command=f"PUBLISH {state.last_topic}", details=payload_txt)
                    if qos == 1 and pid is not None:
                        writer.write(b"\x40\x02" + struct.pack(">H", pid))
                        await writer.drain()
                elif pkt_type == 8:  # SUBSCRIBE
                    pid = struct.unpack(">H", body[:2])[0] if len(body) >= 2 else 1
                    topic = "field/#"
                    try:
                        topic, _ = _read_mqtt_str(body, 2)
                    except Exception:
                        pass
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.mqtt_port, transport="tcp", protocol="mqtt", connection_id=cid, event_type="read", outcome="success", command=f"SUBSCRIBE {sanitize_text(topic, 64)}")
                    writer.write(b"\x90\x03" + struct.pack(">H", pid) + b"\x00")
                    await writer.drain()
                elif pkt_type == 12:  # PINGREQ
                    writer.write(b"\xD0\x00")
                    await writer.drain()
                elif pkt_type == 14:  # DISCONNECT
                    break
        except Exception:
            pass
        finally:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.mqtt_port, transport="tcp", protocol="mqtt", connection_id=cid, event_type="disconnect", outcome="unknown")
            self.limiter.release(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    # --- Modbus TCP (502/tcp) ---
    async def _handle_modbus(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        cid = f"modbus-{uuid.uuid4().hex[:12]}"
        try:
            for _ in range(32):
                hdr = await asyncio.wait_for(reader.readexactly(7), timeout=self.timeout_s)
                tx, proto, length, uid = struct.unpack(">HHHB", hdr)
                if proto != 0 or length < 2 or length > 260:
                    break
                pdu = await asyncio.wait_for(reader.readexactly(length - 1), timeout=self.timeout_s)
                s = self._refresh_settings()
                self.policy.sync_reset(self.states, self._sessions.clear)
                state = self.states.get(src_ip, s, self._boot_monotonic)
                act = await self.policy.maybe_tarpit(src_ip)
                fc = pdu[0]
                if time.monotonic() < state.reboot_until or act == "quarantine":
                    writer.write(modbus_exception(tx, uid, fc, 6))
                    await writer.drain()
                    continue
                if act == "read_only" and fc in (5, 6, 15, 16):
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="write", outcome="failure", command=f"fc{fc}", details="policy=read_only")
                    writer.write(modbus_exception(tx, uid, fc, 4))
                    await writer.drain()
                    continue
                if fc in (3, 4) and len(pdu) == 5:
                    addr, count = struct.unpack(">HH", pdu[1:5])
                    regs = [state.temp_c_tenths, state.humidity_pct, 1 if state.relay_enabled else 0, state.paired_nodes]
                    if addr + count > len(regs) or count < 1:
                        resp = modbus_exception(tx, uid, fc, 2)
                    else:
                        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="read", outcome="success", command=f"fc{fc} addr={addr} count={count}")
                        rpdu = struct.pack(">BB", fc, count * 2) + b"".join(struct.pack(">H", v & 0xFFFF) for v in regs[addr : addr + count])
                        resp = struct.pack(">HHHB", tx, 0, len(rpdu) + 1, uid) + rpdu
                elif fc == 6 and len(pdu) == 5:
                    addr, val = struct.unpack(">HH", pdu[1:5])
                    if addr == 0:
                        state.temp_c_tenths = max(0, min(850, val))
                    elif addr == 1:
                        state.humidity_pct = max(0, min(100, val))
                    elif addr == 2:
                        state.relay_enabled = bool(val)
                    else:
                        writer.write(modbus_exception(tx, uid, fc, 2))
                        await writer.drain()
                        continue
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.modbus_port, transport="tcp", protocol="modbus", connection_id=cid, event_type="write", outcome="success", command=f"fc6 addr={addr} val={val}")
                    resp = struct.pack(">HHHB", tx, 0, 6, uid) + pdu[:5]
                else:
                    resp = modbus_exception(tx, uid, fc, 1)
                writer.write(resp)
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
            return None
        try:
            mtype, code, token, msg_id, path, payload = parse_coap(data)
        except Exception:
            return None
        rtype = 2 if mtype == 0 else 1
        if code == 1:
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.coap_port, transport="udp", protocol="coap", connection_id=cid, event_type="read", outcome="success", command=f"GET {path}")
            if path == "/.well-known/core":
                body = b"</status>;rt=\"gw.status\",</nodes>;rt=\"gw.nodes\""
            else:
                body = json.dumps({"vendor": s.get("vendor"), "model": s.get("model"), "temp_c": state.temp_c_tenths / 10, "humidity_pct": state.humidity_pct, "relay": state.relay_enabled}).encode("utf-8")
            return self.udp_limiter.cap_reply(build_coap(rtype, 0x45, token, msg_id, body))
        if code in (2, 3):
            if act == "read_only":
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.coap_port, transport="udp", protocol="coap", connection_id=cid, event_type="write", outcome="failure", command=f"PUT {path}", details="policy=read_only")
                return self.udp_limiter.cap_reply(build_coap(rtype, 0x83, token, msg_id, b"Read-Only Mode"))
            try:
                obj = json.loads(payload.decode("utf-8", errors="replace")) if payload else {}
                if isinstance(obj, dict) and "relay" in obj:
                    state.relay_enabled = bool(obj["relay"])
            except Exception:
                pass
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.coap_port, transport="udp", protocol="coap", connection_id=cid, event_type="write", outcome="success", command=f"PUT {path}")
            return self.udp_limiter.cap_reply(build_coap(rtype, 0x44, token, msg_id, b'{"status":"updated"}'))
        return self.udp_limiter.cap_reply(build_coap(rtype, 0x80, token, msg_id))

    async def _start_extra_services(self, bind_host: str) -> None:
        mqtt_srv = await asyncio.start_server(self._handle_mqtt, bind_host, self.mqtt_port_target)
        self.mqtt_port = int(mqtt_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(mqtt_srv)

        mb_srv = await asyncio.start_server(self._handle_modbus, bind_host, self.modbus_port_target)
        self.modbus_port = int(mb_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(mb_srv)

        loop = asyncio.get_running_loop()
        coap_udp, _ = await loop.create_datagram_endpoint(lambda: _CoapUdpProtocol(self), local_addr=(bind_host, self.coap_port_target))
        self.coap_port = int(coap_udp.get_extra_info("sockname")[1])
        self._udp_transports.append(coap_udp)  # type: ignore[arg-type]


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="iot-gateway",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = IotGatewayDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
