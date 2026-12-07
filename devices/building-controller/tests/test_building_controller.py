"""Tests for building-controller (CoAP 5683/udp, Modbus 502/tcp, HTTP 80/tcp, adaptation)."""

from __future__ import annotations

import asyncio
import json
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
from app import BuildingControllerDevice, EventLogger  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback")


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
    hdrs = {"Host": "bms"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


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


def _build_coap(code: int, msg_id: int, segments: list[str], payload: bytes = b"") -> bytes:
    out = bytearray(bytes([(1 << 6) | 0, code]) + struct.pack(">H", msg_id))
    prev = 0
    for seg in segments:
        raw = seg.encode("utf-8")
        delta = 11 - prev
        prev = 11
        out.append((delta << 4) | len(raw))
        out.extend(raw)
    if payload:
        out.append(0xFF)
        out.extend(payload)
    return bytes(out)


@pytest.mark.asyncio
async def test_coap_modbus_http_isolation_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-b", device_id="building-controller", device_ip="10.113.137.238")
    device = BuildingControllerDevice(
        settings, logger, http_port_override=0, coap_port_override=0, modbus_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. CoAP discovery (/.well-known/core) + PUT /control
        disc = await _udp_exchange(device.coap_port, _build_coap(1, 100, [".well-known", "core"]))
        assert b"bms.control" in disc

        put_resp = await _udp_exchange(device.coap_port, _build_coap(3, 101, ["control"], b'{"lighting_pct":25}'))
        assert put_resp[1] == 0x44

        # 2. Modbus FC3 reads lighting_pct=25 synced with CoAP!
        r, w = await asyncio.open_connection("127.0.0.1", device.modbus_port)
        w.write(struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 1, 1))
        await w.drain()
        mb_resp = await asyncio.wait_for(r.readexactly(11), timeout=3.0)
        assert struct.unpack(">H", mb_resp[9:11])[0] == 25
        w.close()
        await w.wait_closed()

        # 3. HTTP console reflects lighting 25% & zero tells.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "facility", "password": "sbbc400bms"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("BMS_SID=", 1)[1].split(";", 1)[0]
        status_html = (await _http_send(device.http_port, _req("GET", "/status", headers={"Cookie": f"BMS_SID={sid}"}))).decode("latin-1")
        assert "25 %" in status_html and "SBBC-50911" in status_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in status_html.lower()

        # 4. read_only rejects CoAP PUT /control with 4.03 Forbidden.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        ro_resp = await _udp_exchange(device.coap_port, _build_coap(3, 102, ["control"], b'{"lighting_pct":99}'))
        assert ro_resp[1] == 0x83

        events = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert any(ev["protocol"] == "coap" and ev["event_type"] == "read" for ev in events)
        assert any(ev["protocol"] == "coap" and ev["event_type"] == "write" and ev["outcome"] == "success" for ev in events)
        assert any(ev["protocol"] == "modbus" and ev["event_type"] == "read" for ev in events)
        assert any(ev.get("details") == "policy=read_only" for ev in events)
    finally:
        await device.stop()
