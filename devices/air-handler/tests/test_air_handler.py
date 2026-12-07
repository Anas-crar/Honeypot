"""Tests for air-handler (BACnet/IP 47808/udp + HTTP 80/tcp, per-IP isolation, adaptation)."""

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
from app import AirHandlerDevice, EventLogger  # noqa: E402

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
    hdrs = {"Host": "ahu"}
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


def _bvlc(apdu: bytes) -> bytes:
    npdu = b"\x01\x00"
    return struct.pack(">BBH", 0x81, 0x0A, 4 + len(npdu) + len(apdu)) + npdu + apdu


@pytest.mark.asyncio
async def test_bacnet_http_isolation_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="pi", device_id="air-handler", device_ip="10.113.137.120")
    device = AirHandlerDevice(
        settings, logger, http_port_override=0, bacnet_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. BACnet Who-Is -> I-Am
        iam = await _udp_exchange(device.bacnet_port, _bvlc(b"\x10\x08"))
        assert iam[6:8] == b"\x10\x00"

        # 2. BACnet WriteProperty AV:1 setpoint=24.5 C
        obj_av1 = struct.pack(">I", (2 << 22) | 1)
        wp = _bvlc(b"\x00\x00\x01\x0f\x0c" + obj_av1 + b"\x19\x55\x3e\x44" + struct.pack(">f", 24.5) + b"\x3f")
        wp_ack = await _udp_exchange(device.bacnet_port, wp)
        assert wp_ack[6:9] == b"\x20\x01\x0f"

        # 3. HTTP console reflects 24.5 C & no tells.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "hvacop", "password": "nwahu30ctl"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("AHU_SID=", 1)[1].split(";", 1)[0]
        status_html = (await _http_send(device.http_port, _req("GET", "/status", headers={"Cookie": f"AHU_SID={sid}"}))).decode("latin-1")
        assert "24.5 C" in status_html and "NWAH-61904" in status_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in status_html.lower()

        # 4. read_only rejects BACnet WriteProperty with Error PDU.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        ro_resp = await _udp_exchange(device.bacnet_port, wp)
        assert ro_resp[6:9] == b"\x50\x01\x0f"

        events = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert any(ev["protocol"] == "bacnet" and ev["event_type"] == "read" for ev in events)
        assert any(ev["protocol"] == "bacnet" and ev["event_type"] == "write" and ev["outcome"] == "success" for ev in events)
        assert any(ev.get("details") == "policy=read_only" for ev in events)
    finally:
        await device.stop()
