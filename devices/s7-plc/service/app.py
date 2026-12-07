"""Bounded S7comm (102/tcp), SNMP (161/udp), and HTTP (80/tcp) handler for s7-plc."""

from __future__ import annotations

import asyncio
import os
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
class S7State(BaseAttackerState):
    hostname: str = "plc-s7-01"
    cpu_mode: str = "RUN"
    db1_words: list[int] = field(default_factory=lambda: [1450, 72, 0, 0, 0, 0, 0, 0])
    marker_0: bool = True
    snmp_location: str = "Bay-3 Line-A"


def _state_factory(settings: dict[str, Any], boot: float) -> S7State:
    plc = settings.get("plc", {})
    return S7State(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "plc-s7-01")),
        cpu_mode=str(plc.get("cpu_mode", "RUN")).upper(),
        db1_words=[int(plc.get("db1_int_0", 1450)), int(plc.get("db1_int_1", 72)), 0, 0, 0, 0, 0, 0],
        marker_0=bool(plc.get("marker_0", True)),
    )


def _sync_state(state: S7State, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


# --- Minimal BER SNMPv1/v2c codec ---
def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(body)) + body


def _ber_int(val: int, tag: int = 0x02) -> bytes:
    if val == 0:
        return _ber_tlv(tag, b"\x00")
    raw = val.to_bytes((val.bit_length() + 8) // 8, "big", signed=True)
    return _ber_tlv(tag, raw)


def _ber_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for num in parts[2:]:
        if num == 0:
            out.append(0)
            continue
        enc = []
        while num > 0:
            enc.append(num & 0x7F)
            num >>= 7
        enc.reverse()
        for i in range(len(enc) - 1):
            enc[i] |= 0x80
        out.extend(enc)
    return _ber_tlv(0x06, bytes(out))


def _read_tlv(buf: bytes, idx: int) -> tuple[int, bytes, int]:
    if idx + 2 > len(buf):
        raise ValueError("truncated BER")
    tag = buf[idx]
    lbyte = buf[idx + 1]
    idx += 2
    if lbyte < 0x80:
        length = lbyte
    else:
        nbytes = lbyte & 0x7F
        if nbytes == 0 or nbytes > 3 or idx + nbytes > len(buf):
            raise ValueError("bad BER length")
        length = int.from_bytes(buf[idx : idx + nbytes], "big")
        idx += nbytes
    if idx + length > len(buf):
        raise ValueError("BER length past end")
    return tag, buf[idx : idx + length], idx + length


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return "0.0"
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _parse_snmp(pkt: bytes) -> tuple[int, str, int, int, list[tuple[str, int, bytes]]]:
    tag, msg_body, _ = _read_tlv(pkt, 0)
    if tag != 0x30:
        raise ValueError("not SEQUENCE")
    _, ver_raw, pos = _read_tlv(msg_body, 0)
    ver = int.from_bytes(ver_raw, "big", signed=True)
    _, comm_raw, pos = _read_tlv(msg_body, pos)
    community = comm_raw.decode("utf-8", errors="replace")[:64]
    pdu_tag, pdu_body, _ = _read_tlv(msg_body, pos)
    _, req_raw, ppos = _read_tlv(pdu_body, 0)
    req_id = int.from_bytes(req_raw, "big", signed=True)
    _, _, ppos = _read_tlv(pdu_body, ppos)  # error-status
    _, _, ppos = _read_tlv(pdu_body, ppos)  # error-index
    _, vbl_raw, _ = _read_tlv(pdu_body, ppos)
    varbinds: list[tuple[str, int, bytes]] = []
    vpos = 0
    while vpos < len(vbl_raw):
        _, vb_raw, vpos = _read_tlv(vbl_raw, vpos)
        _, oid_raw, vp2 = _read_tlv(vb_raw, 0)
        vtag, vval, _ = _read_tlv(vb_raw, vp2)
        varbinds.append((_decode_oid(oid_raw), vtag, vval))
    return ver, community, pdu_tag, req_id, varbinds


def _build_snmp_response(ver: int, community: str, req_id: int, err_status: int, err_idx: int, vbs: list[tuple[str, bytes]]) -> bytes:
    vb_encoded = b"".join(_ber_tlv(0x30, _ber_oid(oid) + val_tlv) for oid, val_tlv in vbs)
    pdu = (
        _ber_int(req_id)
        + _ber_int(err_status)
        + _ber_int(err_idx)
        + _ber_tlv(0x30, vb_encoded)
    )
    msg = _ber_int(ver) + _ber_tlv(0x04, community.encode("utf-8")) + _ber_tlv(0xA2, pdu)
    return _ber_tlv(0x30, msg)


class _SnmpUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "S7PlcDevice") -> None:
        self.device = device
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        reply = self.device._process_snmp_datagram(addr[0], addr[1], data)
        if reply:
            self.transport.sendto(reply, addr)


class S7PlcDevice(SharedHttpDevice):
    """Async S7comm + SNMP + HTTP PLC with per-IP isolated DB1/SNMP state."""

    cookie_name = "S7_SID"
    http_server_header = "Vektor-Embedded-Web/4.2"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        s7_port_override: int | None = None,
        snmp_port_override: int | None = None,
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
        self.s7_port_target = s7_port_override if s7_port_override is not None else service_port(self.settings, "s7", 102)
        self.snmp_port_target = snmp_port_override if snmp_port_override is not None else service_port(self.settings, "snmp", 161)
        self.s7_port = self.s7_port_target
        self.snmp_port = self.snmp_port_target
        limits = self.settings.get("limits", {})
        self.udp_limiter = UdpRateLimiter(
            max_pps_per_ip=int(limits.get("udp_max_pps", 15)),
            max_reply_bytes=int(limits.get("udp_max_reply_bytes", 1024)),
        )

    def _extra_render_values(self, state: S7State) -> dict[str, str]:
        return {
            "CPU_MODE": state.cpu_mode,
            "MODE_RUN": "selected" if state.cpu_mode == "RUN" else "",
            "MODE_STOP": "selected" if state.cpu_mode != "RUN" else "",
            "DB1_W0": str(state.db1_words[0]),
            "DB1_W1": str(state.db1_words[1]),
            "MARKER_0": "Enabled (1)" if state.marker_0 else "Bypassed (0)",
            "M0_ON": "selected" if state.marker_0 else "",
            "M0_OFF": "selected" if not state.marker_0 else "",
            "SNMP_LOCATION": state.snmp_location,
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
        state: S7State,
    ) -> bytes | None:
        if method == "GET" and path == "/control":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("control.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/control":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            mode = (form.get("cpu_mode") or [state.cpu_mode])[0].strip().upper()
            state.cpu_mode = "STOP" if mode == "STOP" else "RUN"
            for idx, key in ((0, "db1_int_0"), (1, "db1_int_1")):
                raw = (form.get(key) or [""])[0].strip()
                if raw.isdigit():
                    state.db1_words[idx] = max(0, min(65535, int(raw)))
            m0 = (form.get("marker_0") or [""])[0].strip()
            if m0 in ("0", "1"):
                state.marker_0 = m0 == "1"
            self._emit_http(
                src_ip,
                src_port,
                cid,
                "write",
                "success",
                method,
                raw_path,
                ua,
                details=f"mode={state.cpu_mode};db1_0={state.db1_words[0]};db1_1={state.db1_words[1]}",
            )
            notice = '<div class="ok">DB1 registers and CPU mode updated.</div>'
            return http_response(
                200,
                "OK",
                self._render("control.html", state, {"NOTICE_BLOCK": notice}),
                server_header=self.http_server_header,
            )
        return None

    # --- S7comm / ISO-TSAP (102/tcp) ---
    def _wrap_tpkt_cotp_dt(self, payload: bytes) -> bytes:
        cotp = b"\x02\xf0\x80"
        total = 4 + len(cotp) + len(payload)
        return struct.pack(">BBH", 3, 0, total) + cotp + payload

    def _process_s7_pdu(self, src_ip: str, src_port: int, cid: str, s7: bytes) -> bytes:
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        if time.monotonic() < state.reboot_until or act == "quarantine":
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                transport="tcp", protocol="s7", connection_id=cid,
                event_type="command", outcome="failure",
                details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            return b""

        if len(s7) < 10 or s7[0] != 0x32:
            return b""
        pdu_ref = s7[4:6]
        param_len, data_len = struct.unpack(">HH", s7[6:10])
        if 10 + param_len + data_len > len(s7):
            return b""
        params = s7[10 : 10 + param_len]
        data = s7[10 + param_len : 10 + param_len + data_len]
        func = params[0] if params else 0

        if func == 0xF0:  # Setup Communication
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                transport="tcp", protocol="s7", connection_id=cid,
                event_type="connect", outcome="success", command="setup_communication",
            )
            ack_params = struct.pack(">BBHHH", 0xF0, 0x00, 1, 1, 240)
            hdr = b"\x32\x03\x00\x00" + pdu_ref + struct.pack(">HH", len(ack_params), 0) + b"\x00\x00"
            return self._wrap_tpkt_cotp_dt(hdr + ack_params)

        if func == 0x04 and len(params) >= 14:  # Read Var (single item DB1/MK)
            area = params[10]
            db_num = struct.unpack(">H", params[8:10])[0]
            byte_addr = int.from_bytes(params[11:14], "big") >> 3
            req_bytes = max(1, min(16, struct.unpack(">H", params[6:8])[0]))
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                transport="tcp", protocol="s7", connection_id=cid,
                event_type="read", outcome="success", command=f"s7_read area=0x{area:02x} db={db_num} off={byte_addr}",
            )
            if area == 0x84 and db_num == 1:
                raw_db = b"".join(struct.pack(">H", w & 0xFFFF) for w in state.db1_words)
                chunk = (raw_db[byte_addr : byte_addr + req_bytes]).ljust(req_bytes, b"\x00")
            else:
                chunk = bytes([1 if state.marker_0 else 0]).ljust(req_bytes, b"\x00")
            ack_params = bytes([0x04, 0x01])
            item_data = struct.pack(">BBH", 0xFF, 0x04, len(chunk) * 8) + chunk
            hdr = b"\x32\x03\x00\x00" + pdu_ref + struct.pack(">HH", len(ack_params), len(item_data)) + b"\x00\x00"
            return self._wrap_tpkt_cotp_dt(hdr + ack_params + item_data)

        if func == 0x05 and len(params) >= 14 and len(data) >= 5:  # Write Var
            area = params[10]
            db_num = struct.unpack(">H", params[8:10])[0]
            byte_addr = int.from_bytes(params[11:14], "big") >> 3
            if act == "read_only":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                    transport="tcp", protocol="s7", connection_id=cid,
                    event_type="write", outcome="failure",
                    command=f"s7_write db={db_num} off={byte_addr}", details="policy=read_only",
                )
                ack_params = bytes([0x05, 0x01])
                hdr = b"\x32\x03\x00\x00" + pdu_ref + struct.pack(">HH", len(ack_params), 1) + b"\x00\x00"
                return self._wrap_tpkt_cotp_dt(hdr + ack_params + b"\x03")
            val_payload = data[4:]
            if area == 0x84 and db_num == 1 and len(val_payload) >= 2:
                word_idx = (byte_addr // 2) % len(state.db1_words)
                state.db1_words[word_idx] = struct.unpack(">H", val_payload[:2])[0]
            elif len(val_payload) >= 1:
                state.marker_0 = bool(val_payload[0])
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                transport="tcp", protocol="s7", connection_id=cid,
                event_type="write", outcome="success", command=f"s7_write area=0x{area:02x} db={db_num} off={byte_addr}",
            )
            ack_params = bytes([0x05, 0x01])
            hdr = b"\x32\x03\x00\x00" + pdu_ref + struct.pack(">HH", len(ack_params), 1) + b"\x00\x00"
            return self._wrap_tpkt_cotp_dt(hdr + ack_params + b"\xff")

        if func in (0x00, 0x28, 0x29):  # SZL / CPU control
            if func == 0x29:
                if act == "read_only":
                    self.logger.emit(
                        src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                        transport="tcp", protocol="s7", connection_id=cid,
                        event_type="write", outcome="failure", command="s7_plc_stop", details="policy=read_only",
                    )
                    hdr = b"\x32\x03\x00\x00" + pdu_ref + struct.pack(">HH", 1, 0) + b"\x81\x04"
                    return self._wrap_tpkt_cotp_dt(hdr + bytes([func]))
                state.cpu_mode = "STOP"
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                    transport="tcp", protocol="s7", connection_id=cid,
                    event_type="write", outcome="success", command="s7_plc_stop",
                )
            else:
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                    transport="tcp", protocol="s7", connection_id=cid,
                    event_type="read", outcome="success", command="s7_szl_identity",
                )
            ident = f"{s.get('vendor')} {s.get('model')} {s.get('serial')} FW {s.get('firmware')}".encode("ascii", "replace")
            ack_params = bytes([func])
            item_data = struct.pack(">BBH", 0xFF, 0x09, len(ident)) + ident
            hdr = b"\x32\x03\x00\x00" + pdu_ref + struct.pack(">HH", len(ack_params), len(item_data)) + b"\x00\x00"
            return self._wrap_tpkt_cotp_dt(hdr + ack_params + item_data)

        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
            transport="tcp", protocol="s7", connection_id=cid,
            event_type="command", outcome="failure", command=f"s7_func_0x{func:02x}",
        )
        hdr = b"\x32\x03\x00\x00" + pdu_ref + struct.pack(">HH", 1, 0) + b"\x81\x04"
        return self._wrap_tpkt_cotp_dt(hdr + bytes([func]))

    async def _handle_s7(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = uuid.uuid4().hex[:12]
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
            transport="tcp", protocol="s7", connection_id=cid,
            event_type="connect", outcome="success",
        )
        try:
            while True:
                await self.policy.maybe_tarpit(src_ip)
                try:
                    tpkt_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=self.timeout_s)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    break
                if tpkt_hdr[0] != 3:
                    break
                pkt_len = struct.unpack(">H", tpkt_hdr[2:4])[0]
                if pkt_len < 7 or pkt_len > 2048:
                    break
                payload = await asyncio.wait_for(reader.readexactly(pkt_len - 4), timeout=self.timeout_s)
                cotp_len = payload[0]
                if cotp_len + 1 > len(payload) or len(payload) < 2:
                    break
                pdu_type = payload[1] & 0xF0
                if pdu_type == 0xE0:  # COTP CR -> CC
                    cc = b"\x11\xd0\x00\x01\x00\x01\x00\xc0\x01\x0a\xc1\x02\x01\x00\xc2\x02\x01\x02"
                    writer.write(struct.pack(">BBH", 3, 0, 4 + len(cc)) + cc)
                    await writer.drain()
                elif pdu_type == 0xF0:  # COTP DT -> S7 PDU
                    reply = self._process_s7_pdu(src_ip, src_port, cid, payload[cotp_len + 1 :])
                    if not reply:
                        break
                    writer.write(reply)
                    await writer.drain()
                else:
                    break
        except Exception as exc:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.s7_port,
                transport="tcp", protocol="s7", connection_id=cid,
                event_type="error", outcome="failure", details=sanitize_text(str(exc), 180),
            )
        finally:
            self.limiter.release(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    # --- SNMPv1/v2c (161/udp) ---
    def _snmp_mib(self, s: dict[str, Any], state: S7State) -> list[tuple[str, bytes]]:
        uptime_cs = int((time.monotonic() - state.boot_monotonic) * 100)
        return [
            ("1.3.6.1.2.1.1.1.0", _ber_tlv(0x04, f"{s.get('vendor')} {s.get('model')} Firmware {s.get('firmware')}".encode("utf-8"))),
            ("1.3.6.1.2.1.1.2.0", _ber_oid("1.3.6.1.4.1.59801.1.740")),
            ("1.3.6.1.2.1.1.3.0", _ber_int(uptime_cs, tag=0x43)),
            ("1.3.6.1.2.1.1.4.0", _ber_tlv(0x04, b"ics-ops@vektor-controls.local")),
            ("1.3.6.1.2.1.1.5.0", _ber_tlv(0x04, state.hostname.encode("utf-8"))),
            ("1.3.6.1.2.1.1.6.0", _ber_tlv(0x04, state.snmp_location.encode("utf-8"))),
        ]

    def _process_snmp_datagram(self, src_ip: str, src_port: int, data: bytes) -> bytes | None:
        if len(data) > 2048 or not self.udp_limiter.allow(src_ip):
            return None
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cid = uuid.uuid4().hex[:12]

        if time.monotonic() < state.reboot_until or act == "quarantine":
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.snmp_port,
                transport="udp", protocol="snmp", connection_id=cid,
                event_type="read", outcome="failure", details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            return None
        try:
            ver, community, pdu_tag, req_id, vbs = _parse_snmp(data)
        except Exception as exc:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.snmp_port,
                transport="udp", protocol="snmp", connection_id=cid,
                event_type="error", outcome="failure", details=sanitize_text(str(exc), 180),
            )
            return None

        mib = self._snmp_mib(s, state)
        mib_map = dict(mib)
        oid_list = [o for o, _ in mib]

        if pdu_tag == 0xA3:  # SetRequest
            if act == "read_only":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.snmp_port,
                    transport="udp", protocol="snmp", connection_id=cid,
                    event_type="write", outcome="failure", command="snmp_set", details="policy=read_only",
                )
                return self.udp_limiter.cap_reply(_build_snmp_response(ver, community, req_id, 17, 1, [(vbs[0][0], _ber_tlv(0x05, b""))]))
            for oid, vtag, vval in vbs[:4]:
                if oid == "1.3.6.1.2.1.1.6.0" and vtag == 0x04:
                    state.snmp_location = sanitize_text(vval.decode("utf-8", errors="replace"), 64) or state.snmp_location
                elif oid == "1.3.6.1.2.1.1.5.0" and vtag == 0x04:
                    state.hostname = sanitize_text(vval.decode("utf-8", errors="replace"), 63) or state.hostname
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.snmp_port,
                transport="udp", protocol="snmp", connection_id=cid,
                event_type="write", outcome="success", command=f"snmp_set {vbs[0][0] if vbs else ''}",
            )
            resp_vbs = [(o, self._snmp_mib(s, state)[oid_list.index(o)][1] if o in oid_list else _ber_tlv(0x05, b"")) for o, _, _ in vbs[:4]]
            return self.udp_limiter.cap_reply(_build_snmp_response(ver, community, req_id, 0, 0, resp_vbs))

        # GetRequest (0xA0) / GetNextRequest (0xA1)
        out_vbs: list[tuple[str, bytes]] = []
        for oid, _, _ in vbs[:6]:
            if pdu_tag == 0xA1:
                nxt = next((m for m in oid_list if tuple(int(x) for x in m.split(".")) > tuple(int(x) for x in oid.split("."))), None)
                if nxt:
                    out_vbs.append((nxt, mib_map[nxt]))
                else:
                    out_vbs.append((oid, _ber_tlv(0x82, b"")))  # endOfMibView
            else:
                out_vbs.append((oid, mib_map.get(oid, _ber_tlv(0x80, b""))))  # noSuchObject
        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.snmp_port,
            transport="udp", protocol="snmp", connection_id=cid,
            event_type="read", outcome="success",
            command=f"snmp_{'getnext' if pdu_tag == 0xA1 else 'get'} {vbs[0][0] if vbs else ''}",
            details=f"community={community}",
        )
        return self.udp_limiter.cap_reply(_build_snmp_response(ver, community, req_id, 0, 0, out_vbs))

    async def _start_extra_services(self, bind_host: str) -> None:
        s7_srv = await asyncio.start_server(self._handle_s7, bind_host, self.s7_port_target)
        self.s7_port = int(s7_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(s7_srv)

        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _SnmpUdpProtocol(self),
            local_addr=(bind_host, self.snmp_port_target),
        )
        self.snmp_port = int(transport.get_extra_info("sockname")[1])
        self._udp_transports.append(transport)  # type: ignore[arg-type]


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="s7-plc",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = S7PlcDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
