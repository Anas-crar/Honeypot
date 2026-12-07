"""Tests for TRAPSIG Stage 4 Simulator CLI and network safety guards."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SIM_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SIM_DIR))

from scenarios import ensure_private_ip, validate_lab_pack  # noqa: E402
import trapsig_sim  # noqa: E402


def test_refuses_public_and_unspecified_ips(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="non-private"):
        ensure_private_ip("8.8.8.8")
    with pytest.raises(ValueError, match="non-private"):
        ensure_private_ip("1.1.1.1")
    with pytest.raises(ValueError, match="non-private"):
        ensure_private_ip("0.0.0.0")
    assert ensure_private_ip("10.113.137.120") == "10.113.137.120"
    assert ensure_private_ip("192.168.56.10") == "192.168.56.10"

    bad_pack = {
        "central_lab_ip": "10.113.137.47",
        "targets": [{"sensor_id": "pi", "device_id": "ip-camera", "lab_ip": "8.8.8.8"}],
    }
    lab_file = tmp_path / "lab.json"
    lab_file.write_text(json.dumps(bad_pack), encoding="utf-8")
    with pytest.raises(ValueError, match="non-private"):
        validate_lab_pack(bad_pack)
    rc = trapsig_sim.main(["--lab", str(lab_file), "run", "benign"])
    assert rc == 1


def test_missing_required_device_stops_with_clear_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pack = {
        "central_lab_ip": "10.113.137.47",
        "targets": [{"sensor_id": "pi", "device_id": "ip-camera", "lab_ip": "10.113.137.120", "running": True}],
    }
    lab_file = tmp_path / "lab.json"
    lab_file.write_text(json.dumps(pack), encoding="utf-8")
    rc = trapsig_sim.main(["--lab", str(lab_file), "run", "plc-tamper"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "industrial-plc" in captured.err


def test_benign_scenario_runs_against_local_http_server(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    seen_paths: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen_paths.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        pack = {
            "central_lab_ip": "127.0.0.1",
            "targets": [
                {
                    "sensor_id": "pi",
                    "device_id": "ip-camera",
                    "lab_ip": "127.0.0.1",
                    "running": True,
                    "ports": [{"name": "http", "port": port}],
                }
            ],
        }
        lab_file = tmp_path / "lab.json"
        lab_file.write_text(json.dumps(pack), encoding="utf-8")
        assert trapsig_sim.main(["--lab", str(lab_file), "targets"]) == 0
        assert trapsig_sim.main(["--lab", str(lab_file), "list"]) == 0
        assert trapsig_sim.main(["--lab", str(lab_file), "run", "benign"]) == 0
        assert seen_paths == ["/", "/styles.css", "/health"]
        out = capsys.readouterr().out
        assert "3/3 step(s) succeeded" in out
    finally:
        server.shutdown()
        server.server_close()


def test_demo_reports_timeout_honestly_and_compares_before_after(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pack = {
        "central_lab_ip": "127.0.0.1",
        "token": "sim-tok",
        "targets": [{"sensor_id": "pi", "device_id": "ip-camera", "lab_ip": "127.0.0.1", "running": True}],
    }
    lab_file = tmp_path / "lab.json"
    lab_file.write_text(json.dumps(pack), encoding="utf-8")

    # 1. Timeout / no confirmed adaptation -> fails cleanly without faking changes.
    import scenarios as sc

    monkeypatch.setattr(sc, "_https_central_request", lambda *_a, **_kw: {"decisions": []})
    monkeypatch.setitem(sc.SCENARIO_RUNNERS, "benign", lambda *_a: [{"step": "GET /", "ok": True, "detail": "HTTP 200"}])
    rc_fail = trapsig_sim.main(["--lab", str(lab_file), "demo", "benign", "--wait", "0.2"])
    assert rc_fail == 1

    # 2. Confirmed adaptation changes second run -> prints comparison table and exits 0.
    calls = {"n": 0}

    def fake_api(*_a: object, **_kw: object) -> dict[str, object]:
        calls["n"] += 1
        if calls["n"] == 1:
            return {"decisions": []}
        return {
            "decisions": [
                {
                    "decision_id": "dec-new-1",
                    "context": "manipulation|it",
                    "chosen_action": "read_only",
                    "demo_mode": True,
                    "confirmed_sensors": {"pi": "2026-12-07T03:00:00Z"},
                }
            ]
        }

    run_idx = {"n": 0}

    def fake_runner(*_a: object) -> list[dict[str, object]]:
        run_idx["n"] += 1
        if run_idx["n"] == 1:
            return [{"step": "POST /settings", "ok": True, "detail": "HTTP 200"}]
        return [{"step": "POST /settings", "ok": False, "detail": "HTTP 403"}]

    monkeypatch.setattr(sc, "_https_central_request", fake_api)
    monkeypatch.setitem(sc.SCENARIO_RUNNERS, "benign", fake_runner)
    rc_ok = trapsig_sim.main(["--lab", str(lab_file), "demo", "benign", "--wait", "2"])
    assert rc_ok == 0
    out = capsys.readouterr().out
    assert "BEFORE vs AFTER COMPARISON" in out
    assert "Changed step(s): 1/1" in out


@pytest.mark.asyncio
async def test_building_attack_scenario_and_read_only_adaptation(tmp_path: Path) -> None:
    import asyncio
    import yaml

    import scenarios as sc

    bms_dir = SIM_DIR.parent / "devices" / "building-controller"
    sys.path.insert(0, str(SIM_DIR.parent / "devices"))
    sys.path.insert(0, str(bms_dir / "service"))
    from _shared.action_policy import ActionPolicyStore  # noqa: E402
    from _shared.device_base import EventLogger, load_settings  # noqa: E402
    from app import BuildingControllerDevice  # noqa: E402

    settings_path = tmp_path / "device.yaml"
    settings = load_settings(bms_dir / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    logger = EventLogger(
        tmp_path / "events.jsonl",
        sensor_id="vm-b",
        device_id="building-controller",
        device_ip="127.0.0.1",
    )
    device = BuildingControllerDevice(
        settings,
        logger,
        http_port_override=0,
        coap_port_override=0,
        modbus_port_override=0,
        settings_path=settings_path,
        action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        target = {
            "sensor_id": "vm-b",
            "device_id": "building-controller",
            "lab_ip": "127.0.0.1",
            "status": "running",
            "ports": [
                {"port": device.coap_port, "protocol": "udp", "name": "coap"},
                {"port": device.modbus_port, "protocol": "tcp", "name": "modbus"},
                {"port": device.http_port, "protocol": "tcp", "name": "http"},
            ],
        }
        before = await asyncio.to_thread(sc.run_building_attack, [target], None)
        assert len(before) == 5
        assert all(step["ok"] for step in before), before

        policy_file.write_text(
            json.dumps(
                {
                    "reset_nonce": 0,
                    "actions": {
                        "127.0.0.1": {
                            "action": "read_only",
                            "expires_at": "2099-01-01T00:00:00Z",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        after = await asyncio.to_thread(sc.run_building_attack, [target], None)
        assert len(after) == 5
        assert after[0]["ok"] and after[1]["ok"] and after[2]["ok"]
        assert not after[3]["ok"] and not after[4]["ok"]
    finally:
        await device.stop()
