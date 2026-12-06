"""Tests for shared TRAPSIG device base and Cowrie event mapper."""

from __future__ import annotations

import json
import sys
from pathlib import Path

DEVICES_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(DEVICES_DIR))

from _shared.action_policy import ActionPolicyStore  # noqa: E402
from _shared.cowrie_bridge import map_cowrie_event, tail_cowrie_json_file, write_cowrie_config  # noqa: E402
from _shared.device_base import EventLogger, TTLStateStore, BaseAttackerState  # noqa: E402


def test_cowrie_config_removes_default_identities_and_maps_events(tmp_path: Path) -> None:
    settings = {
        "vendor": "Bramble Compute",
        "model": "BC-220G",
        "firmware": "4.2.0",
        "serial": "BC220-1009",
        "hostname": "bc220-edge",
        "credentials": {"username": "ops", "password": "edge-secret-9"},
        "cowrie": {
            "ssh_enabled": True,
            "ssh_port": 22,
            "telnet_enabled": False,
            "kernel_version": "6.1.0-21-amd64",
        },
    }
    runtime_dir = tmp_path / "cowrie"
    cfg_path, userdb_path, _ = write_cowrie_config(settings, "10.113.137.50", runtime_dir=runtime_dir)

    cfg_text = cfg_path.read_text(encoding="utf-8")
    assert "hostname = bc220-edge" in cfg_text
    assert "svr04" not in cfg_text
    assert "ops:passwd:edge-secret-9" in userdb_path.read_text(encoding="utf-8")
    assert (runtime_dir / "lib" / "ssh_host_ed25519_key").exists()
    assert (runtime_dir / "etc" / "contents" / "etc" / "hosts").read_text(encoding="utf-8").endswith("10.113.137.50 bc220-edge\n")

    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-c", device_id="edge-server", device_ip="10.113.137.50")

    dl_file = tmp_path / "tmp_dl"
    dl_file.write_bytes(b"payload")
    events = [
        {"eventid": "cowrie.session.connect", "src_ip": "10.0.0.99", "src_port": 51001, "session": "s1"},
        {"eventid": "cowrie.login.failed", "src_ip": "10.0.0.99", "src_port": 51001, "session": "s1", "username": "root", "password": "123"},
        {"eventid": "cowrie.login.success", "src_ip": "10.0.0.99", "src_port": 51001, "session": "s1", "username": "ops", "password": "edge-secret-9"},
        {"eventid": "cowrie.command.input", "src_ip": "10.0.0.99", "src_port": 51001, "session": "s1", "input": "uname -a"},
        {"eventid": "cowrie.session.file_download", "src_ip": "10.0.0.99", "src_port": 51001, "session": "s1", "url": "http://bad/bot", "shasum": "abcd", "outfile": "/tmp/fake"},
        {"eventid": "cowrie.session.closed", "src_ip": "10.0.0.99", "src_port": 51001, "session": "s1"},
    ]
    for rec in events:
        map_cowrie_event(rec, logger=logger, default_dst_port=22, default_protocol="ssh")

    rows = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
    assert [r["event_type"] for r in rows] == ["connect", "auth_attempt", "auth_attempt", "command", "download_attempt", "disconnect"]
    assert rows[1]["outcome"] == "failure"
    assert rows[2]["outcome"] == "success"
    assert rows[3]["command"] == "uname -a"
    assert rows[4]["details"] == "sha256=abcd"


def test_tail_cowrie_json_file_reads_incrementally(tmp_path: Path) -> None:
    cowrie_json = tmp_path / "cowrie.json"
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-c", device_id="edge-server", device_ip="10.113.137.201")
    cowrie_json.write_text(
        json.dumps({"eventid": "cowrie.command.input", "src_ip": "10.0.0.5", "src_port": 4000, "session": "s2", "input": "id"}) + "\n",
        encoding="utf-8",
    )
    offset = tail_cowrie_json_file(cowrie_json, 0, logger=logger, default_dst_port=22, default_protocol="ssh")
    assert offset > 0
    with cowrie_json.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"eventid": "cowrie.command.input", "src_ip": "10.0.0.5", "src_port": 4000, "session": "s2", "input": "uname -a"}) + "\n")
    offset2 = tail_cowrie_json_file(cowrie_json, offset, logger=logger, default_dst_port=22, default_protocol="ssh")
    assert offset2 > offset
    rows = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
    assert [r["command"] for r in rows] == ["id", "uname -a"]


def test_ttl_state_store_caps_ips() -> None:
    store = TTLStateStore(lambda _s, b: BaseAttackerState(boot_monotonic=b), ttl_s=60.0, max_ips=3)
    for idx in range(5):
        store.get(f"10.0.0.{idx}", {}, 1.0)
    assert len(store._states) == 3


def test_action_policy_expiry_protection_and_reset(tmp_path: Path) -> None:
    pfile = tmp_path / "actions.json"
    store = TTLStateStore(lambda _s, b: BaseAttackerState(boot_monotonic=b), ttl_s=60.0, max_ips=8)
    store.get("10.0.0.50", {}, 1.0)
    policy = ActionPolicyStore(pfile, protected_ips={"10.0.0.10"})

    pfile.write_text(
        json.dumps({
            "reset_nonce": 1,
            "actions": {
                "10.0.0.50": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"},
                "10.0.0.10": {"action": "quarantine", "expires_at": "2099-01-01T00:00:00Z"},
                "10.0.0.51": {"action": "deny_auth", "expires_at": "2020-01-01T00:00:00Z"},
            },
        }),
        encoding="utf-8",
    )
    assert policy.current_action("10.0.0.50") == "read_only"
    assert policy.current_action("10.0.0.10") == "observe"
    assert policy.current_action("10.0.0.51") == "observe"
    assert policy.sync_reset(store) is True
    assert len(store._states) == 0
