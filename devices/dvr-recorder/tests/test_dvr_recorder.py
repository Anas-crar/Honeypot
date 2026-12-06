"""Tests for dvr-recorder (HTTP, RTSP, Cowrie Telnet configuration/logs, per-IP isolation)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sys
import urllib.parse
from pathlib import Path

import pytest
import yaml

DEVICE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DEVICE_DIR.parent))
sys.path.insert(0, str(DEVICE_DIR / "service"))

from _shared.device_base import load_settings  # noqa: E402
from app import DvrRecorderDevice, EventLogger  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback")


async def _raw_send(port: int, payload: bytes) -> bytes:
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
    hdrs = {"Host": "nvr"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


@pytest.mark.asyncio
async def test_dvr_recorder_full_flow_overrides_and_cowrie_cfg(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-a", device_id="dvr-recorder", device_ip="10.113.137.51")
    runtime_dir = tmp_path / "cowrie"
    device = DvrRecorderDevice(
        settings, logger, http_port_override=0, rtsp_port_override=0,
        settings_path=settings_path, cowrie_runtime_dir=runtime_dir,
    )
    await device.start("127.0.0.1", start_cowrie=False)
    device._configure_cowrie(restart=False)
    try:
        login_page = (await _raw_send(device.http_port, _req("GET", "/"))).decode("latin-1")
        assert "Helios Security" in login_page and "HV-1608N" in login_page
        for tell in FORBIDDEN_TELLS:
            assert tell not in login_page.lower()

        resp = await _raw_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "admin", "password": "nvr2026"}).encode()),
        )
        sid = [ln for ln in resp.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("NVR_SID=", 1)[1].split(";", 1)[0]
        ck = {"Cookie": f"NVR_SID={sid}"}

        for p in ("/status", "/storage", "/network", "/system"):
            page = (await _raw_send(device.http_port, _req("GET", p, headers=ck))).decode("latin-1")
            assert "200 OK" in page and "HV1608-44902" in page
            for tell in FORBIDDEN_TELLS:
                assert tell not in page.lower()

        snap1 = await _raw_send(device.http_port, _req("GET", "/snapshot.jpg?ch=2", headers=ck))
        await asyncio.sleep(0.15)
        snap2 = await _raw_send(device.http_port, _req("GET", "/snapshot.jpg?ch=2", headers=ck))
        assert snap1.partition(b"\r\n\r\n")[2] != snap2.partition(b"\r\n\r\n")[2]

        # Override credentials via settings file -> updates HTTP, RTSP and Cowrie userdb.
        settings["credentials"] = {"username": "secop", "password": "nvr-new-pass"}
        settings["hostname"] = "nvr-west"
        settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

        bad_rtsp = (
            await _raw_send(
                device.rtsp_port,
                f"DESCRIBE rtsp://10.113.137.51/ch1 RTSP/1.0\r\nCSeq: 1\r\nAuthorization: Basic {base64.b64encode(b'admin:nvr2026').decode()}\r\n\r\n".encode(),
            )
        ).decode("latin-1")
        assert "401 Unauthorized" in bad_rtsp

        good_rtsp = (
            await _raw_send(
                device.rtsp_port,
                f"DESCRIBE rtsp://10.113.137.51/ch1 RTSP/1.0\r\nCSeq: 1\r\nAuthorization: Basic {base64.b64encode(b'secop:nvr-new-pass').decode()}\r\n\r\n".encode(),
            )
        ).decode("latin-1")
        assert "200 OK" in good_rtsp
        assert "secop:passwd:nvr-new-pass" in (runtime_dir / "etc" / "userdb.txt").read_text(encoding="utf-8")
        assert "hostname = nvr-west" in (runtime_dir / "etc" / "cowrie.cfg").read_text(encoding="utf-8")

        # Per-IP reboot isolation.
        sid_a = device._create_session("127.0.0.1")
        sid_b = device._create_session("198.51.100.99")
        reb = device._dispatch_http("127.0.0.1", 1000, "r1", "POST", "/system/reboot", {"cookie": f"NVR_SID={sid_a}"}, b"")
        assert b"503 Service Unavailable" in reb
        ok_b = device._dispatch_http("198.51.100.99", 1001, "r2", "GET", "/status", {"cookie": f"NVR_SID={sid_b}"}, b"")
        assert b"200 OK" in ok_b
    finally:
        await device.stop()


def test_device_yaml_services() -> None:
    data = yaml.safe_load((DEVICE_DIR / "device.yaml").read_text(encoding="utf-8"))
    ports = {s["name"]: s["port"] for s in data["services"]}
    assert ports == {"telnet": 23, "http": 80, "rtsp": 554}
