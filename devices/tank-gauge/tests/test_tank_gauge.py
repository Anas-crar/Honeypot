"""Tests for tank-gauge (ATG 10001/tcp + HTTP 80/tcp, per-IP isolation, adaptation)."""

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
from _shared.device_base import load_settings  # noqa: E402
from app import EventLogger, TankGaugeDevice  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback", "veeder")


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
    hdrs = {"Host": "atg"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


@pytest.mark.asyncio
async def test_atg_http_isolation_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-b", device_id="tank-gauge", device_ip="10.113.137.238")
    device = TankGaugeDevice(
        settings, logger, http_port_override=0, atg_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. ATG inventory read and product label write.
        r, w = await asyncio.open_connection("127.0.0.1", device.atg_port)
        w.write(b"\x01I20100\r\n")
        await w.drain()
        inv = (await asyncio.wait_for(r.read(1024), timeout=3.0)).decode("ascii")
        assert "UNLEADED 87" in inv and "Brimstone Metrology" in inv
        for tell in FORBIDDEN_TELLS:
            assert tell not in inv.lower()

        w.write(b"\x01S60101BIO_E85\r\n")
        await w.drain()
        ack = (await asyncio.wait_for(r.read(512), timeout=3.0)).decode("ascii")
        assert "BIO_E85" in ack
        w.close()
        await w.wait_closed()

        # 2. HTTP login reflects updated tank name & live credential reload.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "manager", "password": "tg200fuel"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("ATG_SID=", 1)[1].split(";", 1)[0]
        status_html = (await _http_send(device.http_port, _req("GET", "/status", headers={"Cookie": f"ATG_SID={sid}"}))).decode("latin-1")
        assert "BIO_E85" in status_html and "BMTG-44108" in status_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in status_html.lower()

        # 3. read_only rejects ATG S601 writes while still serving I20100 inventory.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        r2, w2 = await asyncio.open_connection("127.0.0.1", device.atg_port)
        w2.write(b"\x01S60101TAMPERED\r\n")
        await w2.drain()
        ro_resp = (await asyncio.wait_for(r2.read(256), timeout=3.0)).decode("ascii")
        assert "9999FF1B" in ro_resp
        w2.close()
        await w2.wait_closed()

        events = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert any(ev["protocol"] == "atg" and ev["event_type"] == "read" for ev in events)
        assert any(ev["protocol"] == "atg" and ev["event_type"] == "write" and ev["outcome"] == "success" for ev in events)
        assert any(ev.get("details") == "policy=read_only" for ev in events)
    finally:
        await device.stop()
