"""Tests for home-router (HTTP 80, DNS 53 UDP/TCP, SSDP 1900 UDP, UPnP 49152 TCP)."""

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
from app import HomeRouterDevice  # noqa: E402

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
    hdrs = {"Host": "router"}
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


def _dns_query(txid: int, name: str, qtype: int = 1) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, 1)


@pytest.mark.asyncio
async def test_router_dns_ssdp_upnp_http_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-a", device_id="home-router", device_ip="10.113.137.113")
    device = HomeRouterDevice(
        settings, logger,
        http_port_override=0, dns_port_override=0, ssdp_port_override=0, upnp_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. DNS UDP & TCP local resolution + non-forwarding for external domains.
        dns_ok = await _udp_exchange(device.dns_udp_port, _dns_query(0x1234, "vr840-gw.local", 1))
        assert dns_ok[:2] == b"\x12\x34" and (dns_ok[3] & 0x0F) == 0
        assert dns_ok[-4:] == bytes([10, 113, 137, 113])

        r, w = await asyncio.open_connection("127.0.0.1", device.dns_tcp_port)
        q_ext = _dns_query(0x5555, "example.com", 1)
        w.write(struct.pack(">H", len(q_ext)) + q_ext)
        await w.drain()
        ln = struct.unpack(">H", await asyncio.wait_for(r.readexactly(2), timeout=3.0))[0]
        dns_ext = await asyncio.wait_for(r.readexactly(ln), timeout=3.0)
        assert (dns_ext[3] & 0x0F) == 3  # NXDOMAIN (never forwards)
        w.close()
        await w.wait_closed()

        # 2. SSDP M-SEARCH + UPnP rootDesc.xml + HTTP admin login.
        ssdp = await _udp_exchange(
            device.ssdp_port,
            b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: upnp:rootdevice\r\n\r\n",
        )
        assert b"rootDesc.xml" in ssdp and b"VantaLink-IGD" in ssdp

        upnp_xml = (await _http_send(device.upnp_port, _req("GET", "/rootDesc.xml"))).decode("utf-8")
        assert "VR-840AX" in upnp_xml and "VL840-91532" in upnp_xml

        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "admin", "password": "vl840router"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("RTR_SID=", 1)[1].split(";", 1)[0]
        status_html = (await _http_send(device.http_port, _req("GET", "/status", headers={"Cookie": f"RTR_SID={sid}"}))).decode("latin-1")
        assert "VantaLink-Guest" in status_html and "VL840-91532" in status_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in status_html.lower()

        # 3. read_only blocks HTTP /wireless write and UPnP AddPortMapping.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        ro_http = await _http_send(
            device.http_port,
            _req("POST", "/wireless", b"ssid=HackNet&channel=11", headers={"Cookie": f"RTR_SID={sid}"}),
        )
        assert b"403 Forbidden" in ro_http
        ro_soap = await _http_send(device.upnp_port, _req("POST", "/ctl/IPConn", b"<AddPortMapping/>"))
        assert b"500 Internal Server Error" in ro_soap
    finally:
        await device.stop()
