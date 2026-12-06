"""Tests for edge-server (HTTP, Redis RESP2, Cowrie SSH config, per-IP isolation)."""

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

from _shared.device_base import load_settings  # noqa: E402
from app import EdgeServerDevice, EventLogger  # noqa: E402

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
    hdrs = {"Host": "edge"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


@pytest.mark.asyncio
async def test_edge_server_redis_http_cowrie_cfg_and_isolation(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-c", device_id="edge-server", device_ip="10.113.137.53")
    runtime_dir = tmp_path / "cowrie"
    device = EdgeServerDevice(
        settings, logger, http_port_override=0, redis_port_override=0,
        settings_path=settings_path, cowrie_runtime_dir=runtime_dir,
    )
    await device.start("127.0.0.1", start_cowrie=False)
    device._configure_cowrie(restart=False)
    try:
        # 1. Redis SET/GET/INFO + credential override check.
        rr, rw = await asyncio.open_connection("127.0.0.1", device.redis_port)
        rw.write(b"PING\r\nSET telemetry:test ok_val\r\nGET telemetry:test\r\nINFO\r\n")
        await rw.drain()
        resp_blob = b""
        for _ in range(4):
            resp_blob += await asyncio.wait_for(rr.read(4096), timeout=2.0)
            if b"redis_version:7.2.4" in resp_blob:
                break
        assert b"+PONG" in resp_blob and b"ok_val" in resp_blob and b"redis_version:7.2.4" in resp_blob
        for tell in FORBIDDEN_TELLS:
            assert tell not in resp_blob.decode("latin-1").lower()
        rw.write(b"QUIT\r\n")
        await rw.drain()
        rw.close()
        await rw.wait_closed()

        # 2. HTTP console renders Redis KV written by 127.0.0.1 and isolates another IP.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "sysadmin", "password": "bramble220"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("EDGE_SID=", 1)[1].split(";", 1)[0]
        ds = (await _http_send(device.http_port, _req("GET", "/datastore", headers={"Cookie": f"EDGE_SID={sid}"}))).decode("latin-1")
        assert "telemetry:test" in ds and "ok_val" in ds and "BC220-61804" in ds
        for tell in FORBIDDEN_TELLS:
            assert tell not in ds.lower()

        sid_b = device._create_session("198.51.100.88")
        ds_b = device._dispatch_http("198.51.100.88", 9001, "c2", "GET", "/datastore", {"cookie": f"EDGE_SID={sid_b}"}, b"").decode("latin-1")
        assert "telemetry:test" not in ds_b

        # 3. Override credentials -> updates Redis AUTH and Cowrie SSH config/userdb.
        settings["credentials"] = {"username": "ops", "password": "new-edge-pw"}
        settings["hostname"] = "edge-north"
        settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

        rr2, rw2 = await asyncio.open_connection("127.0.0.1", device.redis_port)
        rw2.write(b"AUTH bramble220\r\nAUTH new-edge-pw\r\nQUIT\r\n")
        await rw2.drain()
        auth_out = await asyncio.wait_for(rr2.read(), timeout=2.0)
        assert b"-WRONGPASS" in auth_out and b"+OK" in auth_out
        rw2.close()
        await rw2.wait_closed()

        assert "ops:passwd:new-edge-pw" in (runtime_dir / "etc" / "userdb.txt").read_text(encoding="utf-8")
        assert "hostname = edge-north" in (runtime_dir / "etc" / "cowrie.cfg").read_text(encoding="utf-8")
        assert (runtime_dir / "lib" / "ssh_host_ed25519_key").exists()
    finally:
        await device.stop()

    rows = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
    assert any(ev["protocol"] == "redis" and ev["event_type"] == "write" for ev in rows)


def test_device_yaml_services() -> None:
    data = yaml.safe_load((DEVICE_DIR / "device.yaml").read_text(encoding="utf-8"))
    ports = {s["name"]: s["port"] for s in data["services"]}
    assert ports == {"ssh": 22, "redis": 6379, "http": 80}
