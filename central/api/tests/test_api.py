"""Tests for Central Admin and Sensor APIs (Stage 1)."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

API_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = API_DIR.parents[1]
sys.path.insert(0, str(API_DIR))

from admin_app import create_admin_app  # noqa: E402
from certs import ensure_ca_and_server_cert  # noqa: E402
from sensor_app import create_sensor_app  # noqa: E402
from store import InMemoryStore  # noqa: E402


def test_join_heartbeat_auth_and_one_time_code(tmp_path: Path) -> None:
    store = InMemoryStore(devices_dir=REPO_ROOT / "devices")
    certs_dir = tmp_path / "certs"
    ensure_ca_and_server_cert(certs_dir, ["10.113.137.221"])

    admin = TestClient(create_admin_app(store=store, certs_dir=certs_dir))
    sensor = TestClient(create_sensor_app(store=store, certs_dir=certs_dir))

    # 1. Create one-time join code for Pi.
    res = admin.post("/api/join-codes", json={"sensor_id": "pi", "central_lab_ip": "10.113.137.221"})
    assert res.status_code == 200
    payload = res.json()
    code = payload["code"]
    assert payload["fingerprint"] in payload["join_command"]

    # 2. Invalid join code is rejected.
    bad_join = sensor.post("/api/sensors/join", json={"code": "wrong-code-123", "arch": "arm64"})
    assert bad_join.status_code == 401

    # 3. Valid join code succeeds once and returns token + mTLS certs.
    good_join = sensor.post(
        "/api/sensors/join", json={"code": code, "arch": "arm64", "lab_ip": "10.113.137.88"}
    )
    assert good_join.status_code == 200
    joined = good_join.json()
    assert joined["sensor_id"] == "pi"
    assert "BEGIN CERTIFICATE" in joined["client_crt"]
    assert "BEGIN PRIVATE KEY" in joined["client_key"]

    # 4. Reusing the same one-time code is rejected.
    reuse = sensor.post("/api/sensors/join", json={"code": code, "arch": "arm64"})
    assert reuse.status_code == 401

    # 5. Unauthenticated heartbeat is rejected.
    no_auth = sensor.post(
        "/api/sensors/heartbeat",
        json={"sensor_id": "pi", "lab_ip": "10.113.137.88", "device_status": "stopped"},
    )
    assert no_auth.status_code == 401

    bad_auth = sensor.post(
        "/api/sensors/heartbeat",
        headers={"Authorization": "Bearer invalid-token"},
        json={"sensor_id": "pi", "lab_ip": "10.113.137.88", "device_status": "stopped"},
    )
    assert bad_auth.status_code == 401

    # 6. Authenticated heartbeat returns ip-camera desired settings from device.yaml.
    hb = sensor.post(
        "/api/sensors/heartbeat",
        headers={"Authorization": f"Bearer {joined['token']}"},
        json={
            "sensor_id": "pi",
            "lab_ip": "10.113.137.88",
            "arch": "arm64",
            "memory_total_mb": 3790,
            "memory_used_mb": 320,
            "running_device": "ip-camera",
            "device_status": "running",
        },
    )
    assert hb.status_code == 200
    hb_data = hb.json()
    assert hb_data["desired_device"] == "ip-camera"
    assert hb_data["settings"]["vendor"] == "Kestrel Vision"

    # 7. Admin lists sensors and queries events.
    sensors_list = admin.get("/api/sensors").json()["sensors"]
    assert len(sensors_list) == 1
    assert sensors_list[0]["lab_ip"] == "10.113.137.88"
    assert sensors_list[0]["online"] is True

    store.events.append({
        "event_id": "ev-1",
        "event_time": "2026-12-06T12:00:00Z",
        "sensor_id": "pi",
        "device_id": "ip-camera",
        "src_ip": "10.113.137.55",
        "protocol": "http",
        "event_type": "auth_attempt",
        "outcome": "failure",
    })
    evs = admin.get("/api/events?sensor_id=pi").json()["events"]
    assert len(evs) == 1
    assert evs[0]["src_ip"] == "10.113.137.55"

    # 8. Devices catalog excludes _template and supports assigning + overriding settings on vm-a.
    devices = admin.get("/api/devices").json()["devices"]
    device_ids = {d["id"] for d in devices}
    assert "ip-camera" in device_ids
    assert "template-device" not in device_ids

    vm_code = admin.post("/api/join-codes", json={"sensor_id": "vm-a", "central_lab_ip": "10.113.137.221"}).json()["code"]
    vm_token = sensor.post("/api/sensors/join", json={"code": vm_code, "arch": "amd64", "lab_ip": "10.113.137.90"}).json()["token"]

    bad_assign = admin.post("/api/sensors/vm-a/assign", json={"device_id": "nonexistent"})
    assert bad_assign.status_code == 400

    assign = admin.post("/api/sensors/vm-a/assign", json={"device_id": "ip-camera", "overrides": {}})
    assert assign.status_code == 200
    assert assign.json()["desired_device"] == "ip-camera"

    upd = admin.post(
        "/api/sensors/vm-a/settings",
        json={"hostname": "cam-gate-a", "serial": "KV240-VMA01", "username": "op", "password": "secret-vma"},
    )
    assert upd.status_code == 200
    assert upd.json()["desired_device"] == "ip-camera"

    vm_hb = sensor.post(
        "/api/sensors/heartbeat",
        headers={"Authorization": f"Bearer {vm_token}"},
        json={
            "sensor_id": "vm-a",
            "lab_ip": "10.113.137.90",
            "lab_mac": "08:00:27:11:22:33",
            "arch": "amd64",
            "memory_total_mb": 1000,
            "memory_used_mb": 200,
            "running_device": "ip-camera",
            "device_status": "running",
        },
    ).json()
    assert vm_hb["settings"]["hostname"] == "cam-gate-a"
    assert vm_hb["settings"]["serial"] == "KV240-VMA01"
    assert vm_hb["settings"]["credentials"] == {"username": "op", "password": "secret-vma"}
    assert vm_hb["settings"]["device_mac"] == "08:00:27:11:22:33"

    stop_res = admin.post("/api/sensors/vm-a/assign", json={"device_id": None, "overrides": {}})
    assert stop_res.status_code == 200 and stop_res.json()["desired_device"] is None

    # 9. Demo set applies across joined sensors and skips unjoined ones cleanly.
    for slot, arch_name in (("vm-b", "amd64"), ("vm-c", "amd64")):
        c = admin.post("/api/join-codes", json={"sensor_id": slot, "central_lab_ip": "10.113.137.221"}).json()["code"]
        sensor.post("/api/sensors/join", json={"code": c, "arch": arch_name, "lab_ip": "10.113.137.91"})

    demo = admin.post("/api/demo-set")
    assert demo.status_code == 200
    assert demo.json()["assigned"] == {
        "pi": "ip-camera",
        "vm-a": "dvr-recorder",
        "vm-b": "industrial-plc",
        "vm-c": "edge-server",
    }

    # Compatibility check blocks incompatible arch/RAM on assign.
    store.sensors["vm-b"]["memory_total_mb"] = 128
    incompat = admin.post("/api/sensors/vm-b/assign", json={"device_id": "dvr-recorder", "overrides": {}})
    assert incompat.status_code == 400
    assert "512 MB" in incompat.json()["detail"]


def test_stage4_sessions_detections_simulator_api_and_clear(tmp_path: Path) -> None:
    store = InMemoryStore(devices_dir=REPO_ROOT / "devices")
    certs_dir = tmp_path / "certs"
    ensure_ca_and_server_cert(certs_dir, ["10.113.137.47"])

    with (
        TestClient(create_admin_app(store=store, certs_dir=certs_dir)) as admin,
        TestClient(create_sensor_app(store=store, certs_dir=certs_dir)) as sensor,
    ):
        c = admin.post("/api/join-codes", json={"sensor_id": "pi", "central_lab_ip": "10.113.137.47"}).json()["code"]
        tok = sensor.post("/api/sensors/join", json={"code": c, "arch": "arm64", "lab_ip": "10.113.137.120"}).json()["token"]
        sensor.post(
            "/api/sensors/heartbeat",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "sensor_id": "pi",
                "lab_ip": "10.113.137.120",
                "arch": "arm64",
                "memory_total_mb": 3795,
                "memory_used_mb": 350,
                "running_device": "ip-camera",
                "device_status": "running",
            },
        )

        # Simulator API rejects unauthenticated or bogus bearer tokens.
        assert sensor.get("/api/simulator/targets").status_code == 401
        assert sensor.post("/api/simulator/preflight", json={"marker": "preflight-1"}).status_code == 401
        assert sensor.get("/api/simulator/targets", headers={"Authorization": "Bearer wrong"}).status_code == 401

        # Export simulator pack with token & targets.
        pack = admin.post("/api/simulator/pack", json={"central_lab_ip": "10.113.137.47"}).json()
        sim_headers = {"Authorization": f"Bearer {pack['token']}"}
        targets = sensor.get("/api/simulator/targets", headers=sim_headers).json()["targets"]
        assert len(targets) == 1
        assert targets[0]["device_id"] == "ip-camera"

        # Inject a preflight probe + attack events and confirm detections & preflight pass.
        store.ingest_event_batch(
            "pi",
            [
                {
                    "schema_version": "1.0",
                    "event_id": "ev-pf-1",
                    "event_time": "2026-12-06T12:00:00Z",
                    "sensor_id": "pi",
                    "device_id": "ip-camera",
                    "src_ip": "10.113.137.55",
                    "dst_port": 80,
                    "protocol": "http",
                    "event_type": "http_request",
                    "outcome": "success",
                    "path": "/?preflight=trapsig-pf-abc1",
                    "user_agent": "trapsig-preflight/trapsig-pf-abc1",
                },
                {
                    "schema_version": "1.0",
                    "event_id": "ev-upload-1",
                    "event_time": "2026-12-06T12:00:05Z",
                    "sensor_id": "pi",
                    "device_id": "ip-camera",
                    "src_ip": "10.113.137.55",
                    "dst_port": 80,
                    "protocol": "http",
                    "event_type": "upload_attempt",
                    "outcome": "success",
                    "path": "/system/upload",
                },
            ],
        )

        pf = sensor.post("/api/simulator/preflight", headers=sim_headers, json={"marker": "trapsig-pf-abc1"}).json()
        assert pf["ok"] is True
        assert pf["confirmed_devices"] == ["ip-camera"]

        sessions = admin.get("/api/sessions").json()["sessions"]
        assert len(sessions) == 1
        sess_id = sessions[0]["session_id"]
        assert sessions[0]["highest_severity"] == "critical"

        detail = admin.get(f"/api/sessions/{sess_id}").json()
        assert len(detail["events"]) == 2
        assert any(d["rule_id"] == "R10_firmware_or_file_upload" for d in detail["detections"])

        dets = admin.get("/api/detections").json()
        assert dets["total"] >= 1
        assert dets["engines"]["ml"]["status"] == "not_ready"

        # Update session quiet period and verify persistence.
        cfg = admin.post("/api/config", json={"session_quiet_seconds": 90}).json()
        assert cfg["session_quiet_seconds"] == 90

        # Clear telemetry preserves joined sensors while emptying events and detections.
        cleared = admin.post("/api/data/clear").json()
        assert cleared["cleared_events"] == 2
        assert admin.get("/api/detections").json()["total"] == 0
        assert len(admin.get("/api/sensors").json()["sensors"]) == 1
