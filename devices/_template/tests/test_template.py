"""Baseline verification tests for devices/_template."""

from __future__ import annotations

import asyncio
import json
import sys
import urllib.parse
from pathlib import Path

import pytest

TEMPLATE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TEMPLATE_DIR / "service"))

from app import EventLogger, TemplateDevice, load_settings  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback")


async def _raw_send(port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    data = await reader.read(65536)
    writer.close()
    await writer.wait_closed()
    return data


@pytest.mark.asyncio
async def test_template_device_login_reload_and_no_tells(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(TEMPLATE_DIR / "device.yaml")
    settings_path.write_text(
        (TEMPLATE_DIR / "device.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-a", device_id="template-device", device_ip="10.0.0.9")
    device = TemplateDevice(settings, logger, http_port_override=0, settings_path=settings_path)
    await device.start("127.0.0.1")
    try:
        home = (await _raw_send(device.http_port, b"GET / HTTP/1.1\r\nHost: dev\r\n\r\n")).decode("latin-1")
        assert "200 OK" in home and "Northstar Systems" in home
        for tell in FORBIDDEN_TELLS:
            assert tell not in home.lower()

        body = urllib.parse.urlencode({"username": "admin", "password": "changeme123"}).encode()
        resp = await _raw_send(
            device.http_port,
            f"POST /login HTTP/1.1\r\nHost: dev\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body,
        )
        assert b"302 Found" in resp

        bad = await _raw_send(device.http_port, b"BADLINE\r\n\r\n")
        assert b"400 Bad Request" in bad
        for tell in FORBIDDEN_TELLS:
            assert tell not in bad.decode("latin-1").lower()
    finally:
        await device.stop()

    records = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(records) >= 2
    assert all(r["schema_version"] == "1.0" for r in records)
