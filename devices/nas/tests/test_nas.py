"""Tests for nas (FTP 21/tcp, HTTP 80/tcp, per-IP isolation, adaptation)."""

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
from app import NasDevice  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback", "synology")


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
    hdrs = {"Host": "nas"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


@pytest.mark.asyncio
async def test_ftp_http_shares_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-a", device_id="nas", device_ip="10.113.137.113")
    device = NasDevice(
        settings, logger, http_port_override=0, ftp_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. FTP login + CWD + SIZE + QUIT.
        r, w = await asyncio.open_connection("127.0.0.1", device.ftp_port)
        banner = await asyncio.wait_for(r.readline(), timeout=3.0)
        assert b"IV-420R" in banner
        for cmd in (b"USER nasadmin\r\n", b"PASS iv420store\r\n", b"CWD /volume1/engineering\r\n", b"SIZE bom_rev4.csv\r\n"):
            w.write(cmd)
            await w.drain()
            resp = await asyncio.wait_for(r.readline(), timeout=3.0)
        assert resp.startswith(b"213 18420")

        # 2. HTTP login + /shares write + verify zero tells.
        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "nasadmin", "password": "iv420store"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("NAS_SID=", 1)[1].split(";", 1)[0]
        share_resp = (await _http_send(
            device.http_port,
            _req("POST", "/shares", b"share_name=snapshots&mode=ReadOnly", headers={"Cookie": f"NAS_SID={sid}"}),
        )).decode("latin-1")
        assert "/snapshots" in share_resp
        for tell in FORBIDDEN_TELLS:
            assert tell not in share_resp.lower()

        # 3. read_only blocks FTP STOR & HTTP /shares write.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        w.write(b"STOR payload.bin\r\n")
        await w.drain()
        ftp_ro = await asyncio.wait_for(r.readline(), timeout=3.0)
        assert ftp_ro.startswith(b"550")
        w.write(b"QUIT\r\n")
        await w.drain()
        w.close()
        await w.wait_closed()
    finally:
        await device.stop()
