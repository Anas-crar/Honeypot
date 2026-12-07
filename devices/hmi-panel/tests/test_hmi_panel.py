"""Tests for hmi-panel (VNC 5900/tcp auth capture + HTTP 80/tcp HMI, credential reload, read_only)."""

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
from app import EventLogger, HmiPanelDevice  # noqa: E402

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
    hdrs = {"Host": "hmi"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


@pytest.mark.asyncio
async def test_vnc_auth_capture_and_http_hmi_isolation(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-a", device_id="hmi-panel", device_ip="10.113.137.113")
    device = HmiPanelDevice(
        settings, logger, http_port_override=0, vnc_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. VNC RFB 003.008 handshake & VNCAuth challenge capture (no remote desktop).
        r, w = await asyncio.open_connection("127.0.0.1", device.vnc_port)
        ver = await asyncio.wait_for(r.readexactly(12), timeout=3.0)
        assert ver == b"RFB 003.008\n"
        w.write(b"RFB 003.008\n")
        await w.drain()
        sec_types = await asyncio.wait_for(r.readexactly(2), timeout=3.0)
        assert sec_types == b"\x01\x02"
        w.write(b"\x02")
        await w.drain()
        challenge = await asyncio.wait_for(r.readexactly(16), timeout=3.0)
        assert len(challenge) == 16
        w.write(b"\xaa" * 16)
        await w.drain()
        sec_res = await asyncio.wait_for(r.read(64), timeout=3.0)
        assert struct.unpack(">I", sec_res[:4])[0] == 1
        w.close()
        await w.wait_closed()

        # 2. HTTP HMI login + batch update + credential reload + read_only.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "hmiadmin", "password": "aahmi70op"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("HMI_SID=", 1)[1].split(";", 1)[0]
        upd = await _http_send(
            device.http_port,
            _req(
                "POST",
                "/control",
                urllib.parse.urlencode({"active_screen": "MAINTENANCE", "batch_target_kg": "750", "alarm_ack": "1", "interlock_bypass": "1"}).encode(),
                headers={"Cookie": f"HMI_SID={sid}", "Content-Type": "application/x-www-form-urlencoded"},
            ),
        )
        assert b"200 OK" in upd
        status_html = (await _http_send(device.http_port, _req("GET", "/status", headers={"Cookie": f"HMI_SID={sid}"}))).decode("latin-1")
        assert "MAINTENANCE" in status_html and "750 kg" in status_html and "AAHM-19305" in status_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in status_html.lower()

        # Override credentials -> old rejected, new accepted.
        settings["credentials"] = {"username": "supv", "password": "hmi-new-77"}
        settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")
        old_login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "hmiadmin", "password": "aahmi70op"}).encode()),
        )
        assert b"401 Unauthorized" in old_login
        new_login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "supv", "password": "hmi-new-77"}).encode()),
        )
        assert b"302 Found" in new_login

        events = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert any(ev["protocol"] == "vnc" and ev["event_type"] == "auth_attempt" for ev in events)
        assert any(ev["protocol"] == "http" and ev["event_type"] == "write" for ev in events)
    finally:
        await device.stop()
