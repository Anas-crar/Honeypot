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


def test_stage5_adaptation_heartbeat_confirmation_and_reset(tmp_path: Path) -> None:
    store = InMemoryStore(devices_dir=REPO_ROOT / "devices")
    certs_dir = tmp_path / "certs"
    ensure_ca_and_server_cert(certs_dir, ["10.113.137.47"])

    with (
        TestClient(create_admin_app(store=store, certs_dir=certs_dir)) as admin,
        TestClient(create_sensor_app(store=store, certs_dir=certs_dir)) as sensor,
    ):
        c = admin.post("/api/join-codes", json={"sensor_id": "pi", "central_lab_ip": "10.113.137.47"}).json()["code"]
        tok = sensor.post("/api/sensors/join", json={"code": c, "arch": "arm64", "lab_ip": "10.113.137.120"}).json()["token"]

        # Enable Demo Mode cleanly.
        cfg = admin.post("/api/adaptation/config", json={"demo_mode": True}).json()
        assert cfg["demo_mode"] is True
        assert cfg["outcome_window_seconds"] == 60

        # Heartbeat puts pi running ip-camera.
        hb1 = sensor.post(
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
        ).json()
        assert hb1["active_actions"] == []

        # Attacker performs manipulation (setting tamper + firmware upload) on ip-camera.
        store.ingest_event_batch(
            "pi",
            [
                {
                    "schema_version": "1.0",
                    "event_id": "ev-adapt-1",
                    "event_time": store.events[0]["event_time"] if store.events else "2026-12-06T12:00:00Z",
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
        # Ensure event timestamp is within quiet window for open session.
        from store import utc_iso

        store.events[-1]["event_time"] = utc_iso()

        # Next heartbeat receives read_only (unconfirmed until sensor confirms on subsequent heartbeat).
        hb2 = sensor.post(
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
        ).json()
        assert len(hb2["active_actions"]) == 1
        act = hb2["active_actions"][0]
        assert act["action"] == "read_only"
        assert act["src_ip"] == "10.113.137.55"

        # Before sensor ack, active action must NOT show as confirmed.
        pre_overview = admin.get("/api/adaptation").json()
        assert pre_overview["decisions"][0]["confirmed_sensors"] == {}

        # Sensor acks applied action on next heartbeat -> now confirmed!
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
                "applied_action_ids": [act["action_id"]],
            },
        )
        post_overview = admin.get("/api/adaptation").json()
        assert "pi" in post_overview["decisions"][0]["confirmed_sensors"]
        assert post_overview["active_actions"][0]["status"] == "confirmed"

        # Session detail exposes decisions alongside events & detections.
        sess_id = admin.get("/api/sessions").json()["sessions"][0]["session_id"]
        detail = admin.get(f"/api/sessions/{sess_id}").json()
        assert len(detail["decisions"]) == 1

        # Reset clears active actions & increments reset_nonce, keeping raw events + decision history.
        rst = admin.post("/api/adaptation/reset").json()
        assert rst["reset_nonce"] == 1
        assert rst["active_actions"] == []
        assert len(rst["decisions"]) == 1
        assert len(admin.get("/api/events").json()["events"]) == 1

        # Sensor acks reset_nonce -> reset_status shows confirmed.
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
                "confirmed_reset_nonce": 1,
            },
        )
        ack_view = admin.get("/api/adaptation").json()
        assert ack_view["reset_status"][0]["confirmed"] is True

        # Pre-reset events must not re-create an active action on subsequent evaluate cycles.
        hb3 = sensor.post(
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
                "confirmed_reset_nonce": 1,
            },
        ).json()
        assert hb3["active_actions"] == []

        # Simulator read-only adaptation endpoint requires simulator bearer token.
        assert sensor.get("/api/simulator/adaptation").status_code == 401
        pack = admin.post("/api/simulator/pack", json={"central_lab_ip": "10.113.137.47"}).json()
        sim_view = sensor.get("/api/simulator/adaptation", headers={"Authorization": f"Bearer {pack['token']}"}).json()
        assert sim_view["demo_mode"] is True


def test_stage6_api_detection_status_and_model_fallback(tmp_path: Path) -> None:
    from detection import ML_MODEL_FILENAME, ANOMALY_MODEL_FILENAME
    from detection.train import main as train_main
    from store import utc_iso

    models_dir = tmp_path / "models"
    assert (
        train_main(
            [
                "--models-dir",
                str(models_dir),
                "--report-md",
                str(tmp_path / "MODEL_REPORT.md"),
                "--runs-per-class",
                "16",
                "--seed",
                "42",
            ]
        )
        == 0
    )

    store = InMemoryStore(devices_dir=REPO_ROOT / "devices", models_dir=models_dir)
    certs_dir = tmp_path / "certs"
    ensure_ca_and_server_cert(certs_dir, ["10.113.137.47"])

    with TestClient(create_admin_app(store=store, certs_dir=certs_dir)) as admin:
        status = admin.get("/api/detection/status").json()
        assert status["engines"]["ml"]["ready"] is True
        assert status["engines"]["anomaly"]["ready"] is True
        assert status["engines"]["evaluation"]["training_label"] == "trained and tested on lab-generated data"

        now_iso = utc_iso()
        store.ingest_event_batch(
            "vm-b",
            [
                {
                    "schema_version": "1.0",
                    "event_id": "ev-s6-api-1",
                    "event_time": now_iso,
                    "sensor_id": "vm-b",
                    "device_id": "industrial-plc",
                    "src_ip": "10.113.137.99",
                    "dst_port": 502,
                    "protocol": "modbus",
                    "event_type": "read",
                    "outcome": "success",
                    "command": "fc3 addr=0 count=5",
                },
                {
                    "schema_version": "1.0",
                    "event_id": "ev-s6-api-2",
                    "event_time": now_iso,
                    "sensor_id": "vm-b",
                    "device_id": "industrial-plc",
                    "src_ip": "10.113.137.99",
                    "dst_port": 502,
                    "protocol": "modbus",
                    "event_type": "write",
                    "outcome": "success",
                    "command": "fc6 addr=1 val=950",
                },
                {
                    "schema_version": "1.0",
                    "event_id": "ev-s6-api-3",
                    "event_time": now_iso,
                    "sensor_id": "vm-b",
                    "device_id": "industrial-plc",
                    "src_ip": "10.113.137.99",
                    "dst_port": 502,
                    "protocol": "modbus",
                    "event_type": "write",
                    "outcome": "success",
                    "command": "fc5 addr=0 val=0",
                },
            ],
        )
        sessions = admin.get("/api/sessions").json()["sessions"]
        assert len(sessions) == 1
        assert "rules" in sessions[0]["engines_agreed"]
        assert "ml" in sessions[0]["engines_agreed"]
        assert sessions[0]["ml_prediction"]["predicted_stage"] == "manipulation"
        assert len(sessions[0]["ml_prediction"]["top_features"]) >= 1

        # Remove trained models -> API immediately reflects not_ready while rules keep working.
        (models_dir / ML_MODEL_FILENAME).unlink()
        (models_dir / ANOMALY_MODEL_FILENAME).unlink()

        fb_status = admin.get("/api/detection/status").json()
        assert fb_status["engines"]["rules"]["ready"] is True
        assert fb_status["engines"]["ml"]["ready"] is False
        assert fb_status["engines"]["anomaly"]["ready"] is False
        fb_sessions = admin.get("/api/sessions").json()["sessions"]
        assert fb_sessions[0]["engines_agreed"] == ["rules"]


def test_closed_or_already_decided_session_does_not_retrigger_after_expiry() -> None:
    from datetime import datetime, timedelta, timezone

    store = InMemoryStore(devices_dir=REPO_ROOT / "devices")
    c = store.create_join_code("vm-b")["code"]
    assert store.consume_join_code(c) == "vm-b"
    store.register_sensor("vm-b", "tok-vmb", "amd64", "10.113.137.238")
    store.update_heartbeat(
        "vm-b",
        {
            "lab_ip": "10.113.137.238",
            "arch": "amd64",
            "memory_total_mb": 967,
            "memory_used_mb": 450,
            "running_device": "industrial-plc",
            "device_status": "running",
        },
    )

    now_dt = datetime.now(timezone.utc)
    # 1. Active session triggers exactly one adaptation decision.
    store.ingest_event_batch(
        "vm-b",
        [
            {
                "schema_version": "1.0",
                "event_id": "ev-z1",
                "event_time": now_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "sensor_id": "vm-b",
                "device_id": "industrial-plc",
                "src_ip": "10.113.137.55",
                "dst_port": 502,
                "protocol": "modbus",
                "event_type": "write",
                "outcome": "success",
                "command": "fc6 addr=1 val=950",
            }
        ],
    )
    decs1 = store.evaluate_adaptations()
    assert len(decs1) == 1

    # 2. Even after the active action expires, the same (session_id, stage) must NOT re-trigger.
    store.save_active_actions([])
    decs2 = store.evaluate_adaptations()
    assert len(decs2) == 1

    # 3. An old closed session (>300s old) must not trigger a brand-new adaptation either.
    old_dt = now_dt - timedelta(minutes=20)
    store.ingest_event_batch(
        "vm-b",
        [
            {
                "schema_version": "1.0",
                "event_id": "ev-z-old",
                "event_time": old_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "sensor_id": "vm-b",
                "device_id": "industrial-plc",
                "src_ip": "10.113.137.88",
                "dst_port": 502,
                "protocol": "modbus",
                "event_type": "write",
                "outcome": "success",
                "command": "fc6 addr=1 val=950",
            }
        ],
    )
    decs3 = store.evaluate_adaptations()
    assert len(decs3) == 1


def test_elasticsearch_store_evaluate_adaptations_does_not_deadlock() -> None:
    from unittest.mock import MagicMock
    from store import ElasticsearchStore

    es_store = ElasticsearchStore("http://127.0.0.1:9200", devices_dir=REPO_ROOT / "devices")
    es_store.es = MagicMock()
    es_store.es.search.return_value = {"hits": {"hits": []}}
    es_store.es.get.side_effect = Exception("missing")

    sessions, dets = es_store.evaluate_detections()
    assert sessions == [] and dets == []
    assert es_store.evaluate_adaptations() == []


def test_admin_devices_catalog_includes_all_stage7_devices(tmp_path: Path) -> None:
    store = InMemoryStore(devices_dir=REPO_ROOT / "devices")
    certs_dir = tmp_path / "certs"
    ensure_ca_and_server_cert(certs_dir, ["10.113.137.221"])
    admin = TestClient(create_admin_app(store=store, certs_dir=certs_dir))

    resp = admin.get("/api/devices")
    assert resp.status_code == 200
    by_id = {d["id"]: d for d in resp.json()["devices"]}
    expected = {
        "ip-camera",
        "dvr-recorder",
        "industrial-plc",
        "edge-server",
        "s7-plc",
        "tank-gauge",
        "vfd-drive",
        "air-handler",
        "building-controller",
        "hmi-panel",
        "home-router",
        "iot-gateway",
        "nas",
        "office-printer",
        "voip-phone",
        "workstation",
    }
    assert len(expected) == 16
    assert expected.issubset(by_id.keys())
    for dev_id in expected:
        archs = by_id[dev_id]["requirements"]["arches"]
        assert "amd64" in archs
        assert "arm64" in archs
