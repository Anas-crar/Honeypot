"""Tests for Stage 1 ip-camera device."""

from __future__ import annotations

import asyncio
import json
import sys
import urllib.parse
from pathlib import Path

import pytest
import yaml

DEVICE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DEVICE_DIR / "service"))

from app import CameraDevice, EventLogger, load_settings  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback")
VALID_EVENT_TYPES = {
    "connect", "disconnect", "auth_attempt", "command", "http_request",
    "read", "write", "upload_attempt", "download_attempt", "error",
}


async def _raw_send(port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    data = await reader.read(65536)
    writer.close()
    await writer.wait_closed()
    return data


@pytest.mark.asyncio
async def test_camera_login_snapshot_rtsp_and_schema(tmp_path: Path) -> None:
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings["credentials"]["password"] = "custom-pass-99"
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="pi", device_id="ip-camera", device_ip="10.0.0.5")
    device = CameraDevice(settings, logger, http_port_override=0, rtsp_port_override=0)
    await device.start("127.0.0.1")
    try:
        # 1. GET / serves camera login with device.yaml identity and no tells.
        home = (await _raw_send(device.http_port, b"GET / HTTP/1.1\r\nHost: cam\r\n\r\n")).decode("latin-1")
        assert "200 OK" in home
        assert "Kestrel Vision" in home
        assert "KV-240HD" in home
        for tell in FORBIDDEN_TELLS:
            assert tell not in home.lower()

        # 2. Old default password is rejected when overridden; new password succeeds.
        bad_body = urllib.parse.urlencode({"username": "admin", "password": "camera123"}).encode()
        bad_resp = await _raw_send(
            device.http_port,
            f"POST /login HTTP/1.1\r\nHost: cam\r\nContent-Length: {len(bad_body)}\r\n\r\n".encode() + bad_body,
        )
        assert b"401 Unauthorized" in bad_resp

        good_body = urllib.parse.urlencode({"username": "admin", "password": "custom-pass-99"}).encode()
        good_resp = await _raw_send(
            device.http_port,
            f"POST /login HTTP/1.1\r\nHost: cam\r\nContent-Length: {len(good_body)}\r\n\r\n".encode() + good_body,
        )
        assert b"302 Found" in good_resp
        cookie_line = [ln for ln in good_resp.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0]
        sid = cookie_line.split("CAM_SID=", 1)[1].split(";", 1)[0]

        # 3. Authenticated snapshot returns real JPEG bytes; unauthenticated returns 401.
        unauth_snap = await _raw_send(device.http_port, b"GET /snapshot.jpg HTTP/1.1\r\nHost: cam\r\n\r\n")
        assert b"401 Unauthorized" in unauth_snap

        snap = await _raw_send(
            device.http_port,
            f"GET /snapshot.jpg HTTP/1.1\r\nHost: cam\r\nCookie: CAM_SID={sid}\r\n\r\n".encode(),
        )
        _, _, jpg_bytes = snap.partition(b"\r\n\r\n")
        assert jpg_bytes.startswith(b"\xff\xd8\xff")
        assert jpg_bytes.endswith(b"\xff\xd9")

        # 4. RTSP OPTIONS responds without tells.
        rtsp = (await _raw_send(device.rtsp_port, b"OPTIONS * RTSP/1.0\r\nCSeq: 2\r\n\r\n")).decode("latin-1")
        assert "RTSP/1.0 200 OK" in rtsp
        for tell in FORBIDDEN_TELLS:
            assert tell not in rtsp.lower()

        # 5. Malformed request does not crash server.
        malformed = await _raw_send(device.http_port, b"GARBAGE\r\n\r\n")
        assert b"400 Bad Request" in malformed
    finally:
        await device.stop()

    lines = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
    assert len(lines) >= 6
    event_ids = set()
    for ev in lines:
        assert ev["schema_version"] == "1.0"
        assert ev["event_id"] not in event_ids
        event_ids.add(ev["event_id"])
        assert ev["sensor_id"] == "pi"
        assert ev["device_id"] == "ip-camera"
        assert ev["device_ip"] == "10.0.0.5"
        assert ev["src_ip"] == "127.0.0.1"
        assert ev["event_type"] in VALID_EVENT_TYPES
        assert ev["outcome"] in {"success", "failure", "unknown"}
        for value in ev.values():
            assert value is not None


def test_device_yaml_matches_service() -> None:
    data = yaml.safe_load((DEVICE_DIR / "device.yaml").read_text(encoding="utf-8"))
    ports = {s["name"]: s["port"] for s in data["services"]}
    assert ports == {"http": 80, "rtsp": 554}
