"""Tests for industrial-plc (Modbus/TCP + HTTP + FTP, per-IP isolation, credential reload)."""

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
from app import EventLogger, IndustrialPlcDevice  # noqa: E402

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
    hdrs = {"Host": "plc"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


@pytest.mark.asyncio
async def test_plc_modbus_http_ftp_and_per_ip_isolation(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-b", device_id="industrial-plc", device_ip="10.113.137.52")
    device = IndustrialPlcDevice(
        settings, logger, http_port_override=0, modbus_port_override=0, ftp_port_override=0, settings_path=settings_path
    )
    await device.start("127.0.0.1")
    try:
        # 1. Modbus write HR1=1850, read back over Modbus & HTTP; isolated per IP.
        r, w = await asyncio.open_connection("127.0.0.1", device.modbus_port)
        fc6 = struct.pack(">HHHBBHH", 1, 0, 6, 1, 6, 1, 1850)
        w.write(fc6)
        await w.drain()
        fc6_resp = await r.readexactly(12)
        assert fc6_resp == fc6

        fc3 = struct.pack(">HHHBBHH", 2, 0, 6, 1, 3, 1, 1)
        w.write(fc3)
        await w.drain()
        fc3_resp = await r.readexactly(11)
        assert struct.unpack(">H", fc3_resp[9:11])[0] == 1850
        w.close()
        await w.wait_closed()

        # Other IP still sees default 1200 in its own Modbus state.
        adu_other = device._process_modbus_adu("198.51.100.77", 5000, "m2", 3, 1, struct.pack(">BHH", 3, 1, 1))
        assert struct.unpack(">H", adu_other[9:11])[0] == 1200

        # 2. HTTP login & verify written HR1=1850 reflects in HMI registers view without tells.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "operator", "password": "plc400ctrl"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("PLC_SID=", 1)[1].split(";", 1)[0]
        regs_page = (await _http_send(device.http_port, _req("GET", "/registers", headers={"Cookie": f"PLC_SID={sid}"}))).decode("latin-1")
        assert "1850" in regs_page and "AAM4-72019" in regs_page
        for tell in FORBIDDEN_TELLS:
            assert tell not in regs_page.lower()

        # 3. Override credentials -> updates HTTP and FTP together.
        settings["credentials"] = {"username": "eng", "password": "plc-new-99"}
        settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

        fr, fw = await asyncio.open_connection("127.0.0.1", device.ftp_port)
        banner = (await fr.readline()).decode("ascii")
        assert "AA-M400" in banner
        for tell in FORBIDDEN_TELLS:
            assert tell not in banner.lower()
        fw.write(b"USER operator\r\n")
        await fw.drain()
        await fr.readline()
        fw.write(b"PASS plc400ctrl\r\n")
        await fw.drain()
        assert b"530" in await fr.readline()

        fw.write(b"USER eng\r\n")
        await fw.drain()
        await fr.readline()
        fw.write(b"PASS plc-new-99\r\n")
        await fw.drain()
        assert b"230" in await fr.readline()
        fw.write(b"QUIT\r\n")
        await fw.drain()
        fw.close()
        await fw.wait_closed()
    finally:
        await device.stop()

    rows = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
    assert any(ev["protocol"] == "modbus" and ev["event_type"] == "write" for ev in rows)
    assert any(ev["protocol"] == "ftp" and ev["event_type"] == "auth_attempt" and ev["outcome"] == "success" for ev in rows)


def test_device_yaml_services() -> None:
    data = yaml.safe_load((DEVICE_DIR / "device.yaml").read_text(encoding="utf-8"))
    ports = {s["name"]: s["port"] for s in data["services"]}
    assert ports == {"modbus": 502, "http": 80, "ftp": 21}


@pytest.mark.asyncio
async def test_plc_read_only_blocks_modbus_writes_keeps_reads(tmp_path: Path) -> None:
    import struct

    settings = load_settings(DEVICE_DIR / "device.yaml")
    log_file = tmp_path / "events.jsonl"
    actions_file = tmp_path / "actions.json"
    actions_file.write_text(
        json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
        encoding="utf-8",
    )
    logger = EventLogger(log_file, sensor_id="vm-b", device_id="industrial-plc", device_ip="10.113.137.238")
    dev = IndustrialPlcDevice(
        settings,
        logger,
        http_port_override=0,
        modbus_port_override=0,
        ftp_port_override=0,
        action_policy=ActionPolicyStore(actions_file),
    )
    await dev.start("127.0.0.1")
    try:
        mr, mw = await asyncio.open_connection("127.0.0.1", dev.modbus_port)
        # FC3 read succeeds under read_only.
        mw.write(struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 0, 2))
        await mw.drain()
        r_hdr = await mr.readexactly(7)
        _, _, r_len, _ = struct.unpack(">HHHB", r_hdr)
        r_pdu = await mr.readexactly(r_len - 1)
        assert r_pdu[0] == 3

        # FC6 setpoint write returns Modbus exception 0x86 | 0x04 under read_only.
        mw.write(struct.pack(">HHHBBHH", 2, 0, 6, 1, 6, 1, 950))
        await mw.drain()
        w_hdr = await mr.readexactly(7)
        _, _, w_len, _ = struct.unpack(">HHHB", w_hdr)
        w_pdu = await mr.readexactly(w_len - 1)
        assert w_pdu == bytes([0x86, 4])
        mw.close()
        await mw.wait_closed()
    finally:
        await dev.stop()
    rows = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
    assert any(r["event_type"] == "write" and r["outcome"] == "failure" and r.get("details") == "policy=read_only" for r in rows)
