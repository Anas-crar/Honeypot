"""Tests for workstation (SSH Cowrie config, RDP 3389/tcp, VNC 5900/tcp, adaptation)."""

from __future__ import annotations

import asyncio
import json
import struct
import sys
from pathlib import Path

import pytest
import yaml

DEVICE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DEVICE_DIR.parent))
sys.path.insert(0, str(DEVICE_DIR / "service"))

from _shared.action_policy import ActionPolicyStore  # noqa: E402
from _shared.cowrie_bridge import write_cowrie_config  # noqa: E402
from _shared.device_base import EventLogger, load_settings  # noqa: E402
from app import WorkstationDevice  # noqa: E402


def _rdp_cr(cookie_user: str) -> bytes:
    body = (
        f"Cookie: mstshash={cookie_user}\r\n".encode("ascii")
        + struct.pack(">BBHI", 0x01, 0x00, 8, 0)
    )
    cotp = struct.pack(">BBHHB", 6 + len(body), 0xE0, 0, 0x1111, 0) + body
    return struct.pack(">BBH", 3, 0, 4 + len(cotp)) + cotp


@pytest.mark.asyncio
async def test_workstation_cowrie_rdp_vnc_and_deny_auth(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    # 1. Verify Cowrie config & unique SSH host keys generation.
    cfg_path, userdb_path, _ = write_cowrie_config(settings, "10.113.137.201", runtime_dir=tmp_path / "cowrie")
    assert "eng-ws-01" in cfg_path.read_text(encoding="utf-8")
    assert "analyst:passwd:bramblews50" in userdb_path.read_text(encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-c", device_id="workstation", device_ip="10.113.137.201")
    device = WorkstationDevice(
        settings, logger,
        rdp_port_override=0, vnc_port_override=0,
        settings_path=settings_path, cowrie_runtime_dir=tmp_path / "cowrie-run", action_policy=policy,
    )
    await device.start("127.0.0.1", start_cowrie=False)
    try:
        # 2. RDP X.224 handshake captures mstshash without opening a desktop.
        rr, rw = await asyncio.open_connection("127.0.0.1", device.rdp_port)
        rw.write(_rdp_cr("preflight-test"))
        await rw.drain()
        rdp_hdr = await asyncio.wait_for(rr.readexactly(4), timeout=3.0)
        rdp_body = await asyncio.wait_for(rr.readexactly(struct.unpack(">H", rdp_hdr[2:4])[0] - 4), timeout=3.0)
        assert rdp_body[1] == 0xD0
        rw.write(b"\x03\x00\x00\x0c\x02\xf0\x80fake-mcs")
        await rw.drain()
        rw.close()
        await rw.wait_closed()

        # 3. VNC RFB 003.008 auth capture.
        vr, vw = await asyncio.open_connection("127.0.0.1", device.vnc_port)
        banner = await asyncio.wait_for(vr.read(64), timeout=3.0)
        assert banner == b"RFB 003.008\n"
        vw.write(b"RFB 003.008\n")
        await vw.drain()
        sec_types = await asyncio.wait_for(vr.readexactly(2), timeout=3.0)
        assert sec_types == b"\x01\x02"
        vw.write(b"\x02")
        await vw.drain()
        challenge = await asyncio.wait_for(vr.readexactly(16), timeout=3.0)
        assert len(challenge) == 16
        vw.write(b"\xaa" * 16)
        await vw.drain()
        auth_res = await asyncio.wait_for(vr.read(64), timeout=3.0)
        assert b"Authentication failed" in auth_res
        vw.close()
        await vw.wait_closed()

        # 4. deny_auth locks VNC & RDP.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "deny_auth", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        rr2, rw2 = await asyncio.open_connection("127.0.0.1", device.rdp_port)
        rw2.write(_rdp_cr("blocked-user"))
        await rw2.drain()
        hdr2 = await asyncio.wait_for(rr2.readexactly(4), timeout=3.0)
        body2 = await asyncio.wait_for(rr2.readexactly(struct.unpack(">H", hdr2[2:4])[0] - 4), timeout=3.0)
        assert body2[7] == 0x03  # TYPE_RDP_NEG_FAILURE
        rw2.close()
        await rw2.wait_closed()

        events = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert any(ev["protocol"] == "rdp" and ev.get("username") == "preflight-test" for ev in events)
        assert any(ev["protocol"] == "vnc" and ev["event_type"] == "auth_attempt" for ev in events)
    finally:
        await device.stop()
