"""Tests for office-printer (SNMP 161/udp, HTTP 80, FTP 21, Raw PJL 9100)."""

from __future__ import annotations

import asyncio
import json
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
from _shared.protocols import ber_int, ber_oid, ber_tlv  # noqa: E402
from app import OfficePrinterDevice  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback", "hp jetdirect")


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
    hdrs = {"Host": "printer"}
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


def _snmp_get(req_id: int, oid: str) -> bytes:
    vb = ber_tlv(0x30, ber_oid(oid) + ber_tlv(0x05, b""))
    pdu = ber_int(req_id) + ber_int(0) + ber_int(0) + ber_tlv(0x30, vb)
    return ber_tlv(0x30, ber_int(0) + ber_tlv(0x04, b"public") + ber_tlv(0xA0, pdu))


@pytest.mark.asyncio
async def test_printer_pjl_snmp_ftp_http_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-c", device_id="office-printer", device_ip="10.113.137.201")
    device = OfficePrinterDevice(
        settings, logger,
        http_port_override=0, snmp_port_override=0, ftp_port_override=0, raw_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. Raw 9100 PJL INFO ID + print job reflected on /jobs & /status.
        r, w = await asyncio.open_connection("127.0.0.1", device.raw_port)
        w.write(b"@PJL INFO ID\r\n")
        await w.drain()
        pjl_id = await asyncio.wait_for(r.read(), timeout=3.0)
        assert b"Quillmark Imaging QM-M550dn" in pjl_id
        w.close()
        await w.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", device.raw_port)
        w2.write(b'@PJL JOB NAME="Invoice.pdf"\r\nHello printer\r\n')
        w2.write_eof()
        await w2.drain()
        w2.close()
        await w2.wait_closed()

        # 2. SNMP Get sysDescr + FTP banner + HTTP /jobs check.
        snmp_resp = await _udp_exchange(device.snmp_port, _snmp_get(1, "1.3.6.1.2.1.1.1.0"))
        assert b"QM-M550dn" in snmp_resp

        fr, fw = await asyncio.open_connection("127.0.0.1", device.ftp_port)
        assert b"QM-M550dn" in await asyncio.wait_for(fr.readline(), timeout=3.0)
        fw.write(b"QUIT\r\n")
        await fw.drain()
        fw.close()
        await fw.wait_closed()

        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "admin", "password": "qm550print"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("PRT_SID=", 1)[1].split(";", 1)[0]
        jobs_html = (await _http_send(device.http_port, _req("GET", "/jobs", headers={"Cookie": f"PRT_SID={sid}"}))).decode("latin-1")
        assert "Invoice.pdf" in jobs_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in jobs_html.lower()

        # 3. read_only blocks PJL raw write job.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        r3, w3 = await asyncio.open_connection("127.0.0.1", device.raw_port)
        w3.write(b"raw job data")
        w3.write_eof()
        await w3.drain()
        ro_reply = await asyncio.wait_for(r3.read(), timeout=3.0)
        assert b"Media Write Protected" in ro_reply
        w3.close()
        await w3.wait_closed()
    finally:
        await device.stop()
