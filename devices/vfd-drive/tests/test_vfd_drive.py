"""Tests for vfd-drive (EtherNet/IP 44818/tcp + HTTP 80/tcp, per-IP isolation, adaptation)."""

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
from app import EventLogger, VfdDriveDevice  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback", "allen-bradley")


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
    hdrs = {"Host": "vfd"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


def _enip_pkt(cmd: int, sess: int, body: bytes = b"") -> bytes:
    return struct.pack("<HHII8sI", cmd, len(body), sess, 0, b"TRAPSCTX", 0) + body


def _sendrr_cip(sess: int, cip_bytes: bytes) -> bytes:
    cpf = struct.pack("<IHHHHHH", 0, 0, 2, 0, 0, 0x00B2, len(cip_bytes)) + cip_bytes
    return _enip_pkt(0x006F, sess, cpf)


@pytest.mark.asyncio
async def test_enip_http_isolation_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-c", device_id="vfd-drive", device_ip="10.113.137.201")
    device = VfdDriveDevice(
        settings, logger, http_port_override=0, enip_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        r, w = await asyncio.open_connection("127.0.0.1", device.enip_port)
        # 1. ListIdentity + RegisterSession + CIP SetAttributeSingle (freq=575 = 57.5 Hz).
        w.write(_enip_pkt(0x0063, 0))
        await w.drain()
        hdr = await asyncio.wait_for(r.readexactly(24), timeout=3.0)
        ln = struct.unpack("<HHII8sI", hdr)[1]
        id_body = await asyncio.wait_for(r.readexactly(ln), timeout=3.0)
        cpf_cnt, itype, ilen = struct.unpack("<HHH", id_body[:6])
        assert cpf_cnt == 1 and itype == 0x000C
        item = id_body[6 : 6 + ilen]
        assert struct.unpack("<H", item[:2])[0] == 1
        assert struct.unpack(">HH4s", item[2:10]) == (2, device.enip_port, b"\x0a\x71\x89\xc9")
        vendor, dev_type, prod_code, rev_maj, rev_min, status, serial = struct.unpack("<HHHBBHI", item[18:32])
        assert (vendor, dev_type, prod_code, rev_maj, rev_min) == (0x0501, 2, 500, 5, 1)
        name_len = item[32]
        assert item[33 : 33 + name_len] == b"Kestrel Drives KD-V500"
        assert item[33 + name_len] == 0x03

        w.write(_enip_pkt(0x0065, 0, struct.pack("<HH", 1, 0)))
        await w.drain()
        reg_hdr = await asyncio.wait_for(r.readexactly(24), timeout=3.0)
        _, reg_len, sess, *_ = struct.unpack("<HHII8sI", reg_hdr)
        await r.readexactly(reg_len)
        assert sess != 0

        cip_set = bytes([0x10, 0x02, 0x20, 0x01, 0x24, 0x01]) + struct.pack("<H", 575)
        w.write(_sendrr_cip(sess, cip_set))
        await w.drain()
        set_hdr = await asyncio.wait_for(r.readexactly(24), timeout=3.0)
        set_body = await asyncio.wait_for(r.readexactly(struct.unpack("<HHII8sI", set_hdr)[1]), timeout=3.0)
        assert set_body[-2] == 0x00  # CIP general status OK
        w.close()
        await w.wait_closed()

        # 2. HTTP console reflects 57.5 Hz & no tells.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "tech", "password": "kdv500drv"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("VFD_SID=", 1)[1].split(";", 1)[0]
        status_html = (await _http_send(device.http_port, _req("GET", "/status", headers={"Cookie": f"VFD_SID={sid}"}))).decode("latin-1")
        assert "57.5 Hz" in status_html and "KDV5-88214" in status_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in status_html.lower()

        # 3. read_only rejects CIP writes cleanly.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        r2, w2 = await asyncio.open_connection("127.0.0.1", device.enip_port)
        w2.write(_sendrr_cip(sess, cip_set))
        await w2.drain()
        ro_hdr = await asyncio.wait_for(r2.readexactly(24), timeout=3.0)
        ro_body = await asyncio.wait_for(r2.readexactly(struct.unpack("<HHII8sI", ro_hdr)[1]), timeout=3.0)
        assert ro_body[-2] == 0x0E  # Attribute not settable
        w2.close()
        await w2.wait_closed()

        events = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert any(ev["protocol"] == "enip" and ev["event_type"] == "write" and ev["outcome"] == "success" for ev in events)
        assert any(ev.get("details") == "policy=read_only" for ev in events)
    finally:
        await device.stop()
