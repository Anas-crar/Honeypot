"""Tests for s7-plc (S7comm 102/tcp, SNMP 161/udp, HTTP 80/tcp, adaptation, resilience)."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
import urllib.parse
from pathlib import Path

import pytest
import yaml

DEVICE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DEVICE_DIR.parent))
sys.path.insert(0, str(DEVICE_DIR / "service"))

from _shared.action_policy import ActionPolicyStore  # noqa: E402
from _shared.device_base import load_settings  # noqa: E402
from app import EventLogger, S7PlcDevice, _ber_int, _ber_oid, _ber_tlv  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback", "siemens")


async def _http_send(port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    if writer.can_write_eof():
        writer.write_eof()
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), timeout=5.0)
    writer.close()
    await writer.wait_closed()
    return data


def _req(method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None) -> bytes:
    hdrs = {"Host": "s7plc"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


def _tpkt(cotp_and_s7: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, 4 + len(cotp_and_s7)) + cotp_and_s7


def _s7_write_db1(word0: int) -> bytes:
    params = bytes([0x05, 0x01, 0x12, 0x0A, 0x10, 0x02, 0x00, 0x02, 0x00, 0x01, 0x84, 0x00, 0x00, 0x00])
    data = struct.pack(">BBH", 0x00, 0x04, 16) + struct.pack(">H", word0)
    hdr = b"\x32\x01\x00\x00\x00\x02" + struct.pack(">HH", len(params), len(data))
    return _tpkt(b"\x02\xf0\x80" + hdr + params + data)


def _s7_read_db1() -> bytes:
    params = bytes([0x04, 0x01, 0x12, 0x0A, 0x10, 0x02, 0x00, 0x02, 0x00, 0x01, 0x84, 0x00, 0x00, 0x00])
    hdr = b"\x32\x01\x00\x00\x00\x03" + struct.pack(">HH", len(params), 0)
    return _tpkt(b"\x02\xf0\x80" + hdr + params)


def _build_snmp_get(oid: str, community: str = "public") -> bytes:
    vb = _ber_tlv(0x30, _ber_oid(oid) + _ber_tlv(0x05, b""))
    pdu = _ber_int(11) + _ber_int(0) + _ber_int(0) + _ber_tlv(0x30, vb)
    return _ber_tlv(0x30, _ber_int(1) + _ber_tlv(0x04, community.encode()) + _ber_tlv(0xA0, pdu))


async def _udp_exchange(port: int, payload: bytes) -> bytes:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class _Client(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            if not fut.done():
                fut.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(_Client, remote_addr=("127.0.0.1", port))
    try:
        transport.sendto(payload)
        return await asyncio.wait_for(fut, timeout=3.0)
    finally:
        transport.close()


@pytest.mark.asyncio
async def test_s7_snmp_http_isolation_and_adaptation(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-a", device_id="s7-plc", device_ip="10.113.137.113")
    device = S7PlcDevice(
        settings, logger, http_port_override=0, s7_port_override=0, snmp_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. S7 COTP connect + Setup + DB1 write + readback.
        r, w = await asyncio.open_connection("127.0.0.1", device.s7_port)
        cr = _tpkt(b"\x11\xe0\x00\x00\x00\x01\x00\xc1\x02\x01\x00\xc2\x02\x01\x02\xc0\x01\x0a")
        w.write(cr)
        await w.drain()
        cc = await asyncio.wait_for(r.read(64), timeout=3.0)
        assert cc[5] == 0xD0

        setup = _tpkt(b"\x02\xf0\x80\x32\x01\x00\x00\x00\x01\x00\x08\x00\x00\xf0\x00\x00\x01\x00\x01\x01\xe0")
        w.write(setup)
        await w.drain()
        setup_ack = await asyncio.wait_for(r.read(64), timeout=3.0)
        assert setup_ack[7:9] == b"\x32\x03"

        w.write(_s7_write_db1(2220))
        await w.drain()
        wr_ack = await asyncio.wait_for(r.read(64), timeout=3.0)
        assert wr_ack[-1] == 0xFF

        w.write(_s7_read_db1())
        await w.drain()
        rd_ack = await asyncio.wait_for(r.read(64), timeout=3.0)
        assert struct.unpack(">H", rd_ack[-2:])[0] == 2220
        w.close()
        await w.wait_closed()

        # 2. SNMP Get sysDescr -> invented brand, no tells, capped size.
        snmp_resp = await _udp_exchange(device.snmp_port, _build_snmp_get("1.3.6.1.2.1.1.1.0"))
        assert b"Vektor Controls VK-S740" in snmp_resp
        for tell in FORBIDDEN_TELLS:
            assert tell.encode() not in snmp_resp.lower()

        # 3. HTTP login & control page reflects DB1 write + live credential reload.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "engineer", "password": "vk740ctrl"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("S7_SID=", 1)[1].split(";", 1)[0]
        ctrl = (await _http_send(device.http_port, _req("GET", "/control", headers={"Cookie": f"S7_SID={sid}"}))).decode("latin-1")
        assert "2220" in ctrl and "VK74-30812" in ctrl
        for tell in FORBIDDEN_TELLS:
            assert tell not in ctrl.lower()

        # 4. read_only adaptation blocks S7 writes while allowing reads.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        r2, w2 = await asyncio.open_connection("127.0.0.1", device.s7_port)
        w2.write(cr)
        await w2.drain()
        await r2.read(64)
        w2.write(_s7_write_db1(9999))
        await w2.drain()
        blocked_ack = await asyncio.wait_for(r2.read(64), timeout=3.0)
        assert blocked_ack[-1] == 0x03
        w2.close()
        await w2.wait_closed()

        events = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert any(ev["protocol"] == "s7" and ev["event_type"] == "write" and ev["outcome"] == "success" for ev in events)
        assert any(ev["protocol"] == "snmp" and ev["event_type"] == "read" for ev in events)
        assert any(ev.get("details") == "policy=read_only" for ev in events)
    finally:
        await device.stop()
