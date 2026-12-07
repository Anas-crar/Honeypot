"""Tests for voip-phone (SIP 5060/udp, TFTP 69/udp, HTTP 80/tcp)."""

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
from _shared.device_base import EventLogger, load_settings  # noqa: E402
from app import VoipPhoneDevice  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback", "cisco", "polycom")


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
    hdrs = {"Host": "phone"}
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


@pytest.mark.asyncio
async def test_sip_tftp_http_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-b", device_id="voip-phone", device_ip="10.113.137.238")
    device = VoipPhoneDevice(
        settings, logger, http_port_override=0, sip_port_override=0, tftp_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. SIP OPTIONS & REGISTER -> extension reflected on HTTP /status.
        sip_opt = await _udp_exchange(
            device.sip_port,
            b"OPTIONS sip:1042@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060\r\nCall-ID: opt1\r\nCSeq: 1 OPTIONS\r\n\r\n",
        )
        assert b"200 OK" in sip_opt and b"Clearline Telecom CL-410P" in sip_opt

        sip_reg = await _udp_exchange(
            device.sip_port,
            b"REGISTER sip:pbx.clearline.local SIP/2.0\r\nTo: <sip:2088@pbx.clearline.local>\r\nCSeq: 2 REGISTER\r\n\r\n",
        )
        assert b"200 OK" in sip_reg

        # 2. TFTP RRQ cl410.cfg & path-traversal rejection.
        tftp_ok = await _udp_exchange(device.tftp_port, struct.pack(">H", 1) + b"cl410.cfg\x00octet\x00")
        assert tftp_ok[:4] == b"\x00\x03\x00\x01" and b"extension=2088" in tftp_ok and b"cl410voip" not in tftp_ok

        tftp_bad = await _udp_exchange(device.tftp_port, struct.pack(">H", 1) + b"../../etc/passwd\x00octet\x00")
        assert tftp_bad[:4] == b"\x00\x05\x00\x02"

        # 3. HTTP login & zero tells + deny_auth blocks SIP REGISTER.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "admin", "password": "cl410voip"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("VOIP_SID=", 1)[1].split(";", 1)[0]
        status_html = (await _http_send(device.http_port, _req("GET", "/status", headers={"Cookie": f"VOIP_SID={sid}"}))).decode("latin-1")
        assert "2088" in status_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in status_html.lower()

        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "deny_auth", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        sip_deny = await _udp_exchange(
            device.sip_port,
            b"REGISTER sip:pbx.clearline.local SIP/2.0\r\nTo: <sip:9999@pbx.clearline.local>\r\nCSeq: 3 REGISTER\r\n\r\n",
        )
        assert b"403 Forbidden" in sip_deny
    finally:
        await device.stop()
