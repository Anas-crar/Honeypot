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
