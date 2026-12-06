"""Stage 2 realism, schema, per-IP isolation and resilience tests for ip-camera."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import sys
import urllib.parse
from pathlib import Path

import pytest
import yaml
from PIL import Image

DEVICE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DEVICE_DIR.parent))
sys.path.insert(0, str(DEVICE_DIR / "service"))

from _shared.action_policy import ActionPolicyStore  # noqa: E402
from app import CameraDevice, EventLogger, load_settings  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback")
VALID_EVENT_TYPES = {
    "connect", "disconnect", "auth_attempt", "command", "http_request",
    "read", "write", "upload_attempt", "download_attempt", "error",
}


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


def _http_req(method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None) -> bytes:
    hdrs = {"Host": "cam"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


def _extract_cookie(resp: bytes) -> str:
    for line in resp.decode("latin-1").split("\r\n"):
        if line.lower().startswith("set-cookie:"):
            return line.split("CAM_SID=", 1)[1].split(";", 1)[0]
    raise AssertionError("Missing CAM_SID cookie")


def _assert_no_tells(text: str) -> None:
    lower = text.lower()
    for tell in FORBIDDEN_TELLS:
        assert tell not in lower, f"Found forbidden tell {tell!r}"


@pytest.mark.asyncio
async def test_camera_stage2_full_flow_and_dynamic_snapshot(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings["device_mac"] = "02:aa:bb:cc:dd:ee"
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="pi", device_id="ip-camera", device_ip="10.0.0.5")
    device = CameraDevice(settings, logger, http_port_override=0, rtsp_port_override=0, settings_path=settings_path)
    await device.start("127.0.0.1")
    try:
        # 1. Login page & failed auth + successful auth.
        home = (await _raw_send(device.http_port, _http_req("GET", "/"))).decode("latin-1")
        assert "200 OK" in home
        assert "Kestrel Vision" in home and "KV-240HD" in home
        _assert_no_tells(home)

        bad_login = urllib.parse.urlencode({"username": "admin", "password": "wrong"}).encode()
        bad_resp = await _raw_send(device.http_port, _http_req("POST", "/login", bad_login))
        assert b"401 Unauthorized" in bad_resp

        good_login = urllib.parse.urlencode({"username": "admin", "password": "camera123"}).encode()
        good_resp = await _raw_send(device.http_port, _http_req("POST", "/login", good_login))
        assert b"302 Found" in good_resp
        sid = _extract_cookie(good_resp)
        cookie_hdr = {"Cookie": f"CAM_SID={sid}"}

        # 2. All authenticated pages render cleanly with matching identity & MAC, no tells.
        for path in ("/status", "/settings", "/network", "/system"):
            page = (await _raw_send(device.http_port, _http_req("GET", path, headers=cookie_hdr))).decode("latin-1")
            assert "200 OK" in page
            assert "KV240-88412" in page
            assert "kv240-cam" in page
            _assert_no_tells(page)
            if path in ("/status", "/network"):
                assert "02:aa:bb:cc:dd:ee" in page

        # 3. Unknown path serves branded 404 without tells.
        not_found = (await _raw_send(device.http_port, _http_req("GET", "/nonexistent", headers=cookie_hdr))).decode("latin-1")
        assert "404 Not Found" in not_found
        assert "Kestrel Vision KV-240HD" in not_found
        _assert_no_tells(not_found)

        # 4. Dynamic JPEG snapshot changes timestamp across frames.
        unauth_snap = await _raw_send(device.http_port, _http_req("GET", "/snapshot.jpg"))
        assert b"401 Unauthorized" in unauth_snap

        snap1 = await _raw_send(device.http_port, _http_req("GET", "/snapshot.jpg", headers=cookie_hdr))
        _, _, jpg1 = snap1.partition(b"\r\n\r\n")
        await asyncio.sleep(0.15)
        snap2 = await _raw_send(device.http_port, _http_req("GET", "/snapshot.jpg", headers=cookie_hdr))
        _, _, jpg2 = snap2.partition(b"\r\n\r\n")
        assert jpg1 != jpg2
        img1 = Image.open(io.BytesIO(jpg1))
        img2 = Image.open(io.BytesIO(jpg2))
        assert img1.size == (640, 360) and img2.size == (640, 360)

        # 5. Firmware upload logs filename, size and SHA-256 and never stores bytes.
        payload = b"FAKE-FIRMWARE-IMAGE-CONTENT-v9"
        boundary = "----trapsigtestboundary"
        mp_body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="firmware"; filename="evil-fw.bin"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("ascii") + payload + f"\r\n--{boundary}--\r\n".encode("ascii")
        up_resp = await _raw_send(
            device.http_port,
            _http_req(
                "POST",
                "/system/upload",
                mp_body,
                headers={"Cookie": f"CAM_SID={sid}", "Content-Type": f"multipart/form-data; boundary={boundary}"},
            ),
        )
        assert b"200 OK" in up_resp
        assert b"evil-fw.bin" in up_resp
        assert not list(tmp_path.glob("*evil-fw*"))

        # 6. Dashboard settings reload updates HTTP and RTSP credentials immediately.
        settings["hostname"] = "cam-east-wing"
        settings["serial"] = "KV240-NEW99"
        settings["credentials"] = {"username": "operator", "password": "rotated-pw-42"}
        settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

        # Old credentials rejected on both HTTP & RTSP.
        old_rtsp_tok = base64.b64encode(b"admin:camera123").decode("ascii")
        rtsp_bad = (
            await _raw_send(
                device.rtsp_port,
                f"DESCRIBE rtsp://10.0.0.5/stream1 RTSP/1.0\r\nCSeq: 1\r\nAuthorization: Basic {old_rtsp_tok}\r\n\r\n".encode(),
            )
        ).decode("latin-1")
        assert "RTSP/1.0 401 Unauthorized" in rtsp_bad

        http_old = await _raw_send(device.http_port, _http_req("POST", "/login", good_login))
        assert b"401 Unauthorized" in http_old

        # New credentials accepted on both HTTP & RTSP.
        new_rtsp_tok = base64.b64encode(b"operator:rotated-pw-42").decode("ascii")
        rtsp_good = (
            await _raw_send(
                device.rtsp_port,
                f"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"
                f"DESCRIBE rtsp://10.0.0.5/stream1 RTSP/1.0\r\nCSeq: 2\r\nAuthorization: Basic {new_rtsp_tok}\r\n\r\n"
                f"TEARDOWN rtsp://10.0.0.5/stream1 RTSP/1.0\r\nCSeq: 3\r\n\r\n".encode(),
            )
        ).decode("latin-1")
        assert rtsp_good.count("RTSP/1.0 200 OK") == 3
        assert "application/sdp" in rtsp_good
        _assert_no_tells(rtsp_good)

        new_login = urllib.parse.urlencode({"username": "operator", "password": "rotated-pw-42"}).encode()
        http_new = await _raw_send(device.http_port, _http_req("POST", "/login", new_login))
        assert b"302 Found" in http_new
        sid2 = _extract_cookie(http_new)
        status2 = (await _raw_send(device.http_port, _http_req("GET", "/status", headers={"Cookie": f"CAM_SID={sid2}"}))).decode("latin-1")
        assert "cam-east-wing" in status2
        assert "KV240-NEW99" in status2

        # 7. Oversized headers and malformed requests do not crash server.
        oversized = b"GET / HTTP/1.1\r\nX-Pad: " + (b"A" * 5000) + b"\r\n\r\n"
        assert b"400 Bad Request" in await _raw_send(device.http_port, oversized)
        assert b"400 Bad Request" in await _raw_send(device.http_port, b"BADREQUEST\r\n\r\n")
    finally:
        await device.stop()

    expected_sha = hashlib.sha256(b"FAKE-FIRMWARE-IMAGE-CONTENT-v9").hexdigest()
    events = [json.loads(ln) for ln in log_file.read_text(encoding="utf-8").splitlines()]
    assert any(
        ev["event_type"] == "upload_attempt" and expected_sha in ev.get("details", "") and "evil-fw.bin" in ev.get("details", "")
        for ev in events
    )
    event_ids = set()
    for ev in events:
        assert ev["schema_version"] == "1.0"
        assert ev["event_id"] not in event_ids
        event_ids.add(ev["event_id"])
        assert ev["event_type"] in VALID_EVENT_TYPES
        assert ev["outcome"] in {"success", "failure", "unknown"}


def test_per_attacker_ip_isolation_settings_and_reboot(tmp_path: Path) -> None:
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings["limits"]["reboot_duration_s"] = 5
    logger = EventLogger(tmp_path / "events.jsonl", sensor_id="vm-a", device_id="ip-camera", device_ip="10.0.0.6")
    device = CameraDevice(settings, logger)

    sid_a = device._create_session("198.51.100.10")
    sid_b = device._create_session("198.51.100.20")

    # Attacker A modifies camera settings and hostname; Attacker B must still see defaults.
    body_a = urllib.parse.urlencode(
        {"device_name": "HackedCam", "osd_label": "PWNED", "resolution": "640x480", "bitrate_kbps": "512", "new_password": "pwA"}
    ).encode()
    res_a = device._dispatch_http("198.51.100.10", 40001, "c1", "POST", "/settings", {"cookie": f"CAM_SID={sid_a}"}, body_a)
    assert b"200 OK" in res_a and b"HackedCam" in res_a

    status_b = device._dispatch_http("198.51.100.20", 40002, "c2", "GET", "/status", {"cookie": f"CAM_SID={sid_b}"}, b"")
    assert b"Gate Cam 01" in status_b and b"HackedCam" not in status_b

    # Attacker A triggers reboot -> only Attacker A gets 503; Attacker B stays online.
    reb_a = device._dispatch_http("198.51.100.10", 40003, "c3", "POST", "/system/reboot", {"cookie": f"CAM_SID={sid_a}"}, b"")
    assert b"503 Service Unavailable" in reb_a
    follow_a = device._dispatch_http("198.51.100.10", 40004, "c4", "GET", "/status", {"cookie": f"CAM_SID={sid_a}"}, b"")
    assert b"503 Service Unavailable" in follow_a
    follow_b = device._dispatch_http("198.51.100.20", 40005, "c5", "GET", "/status", {"cookie": f"CAM_SID={sid_b}"}, b"")
    assert b"200 OK" in follow_b


def test_device_yaml_matches_service() -> None:
    data = yaml.safe_load((DEVICE_DIR / "device.yaml").read_text(encoding="utf-8"))
    ports = {s["name"]: s["port"] for s in data["services"]}
    assert ports == {"http": 80, "rtsp": 554}


def test_camera_enforces_deny_auth_read_only_and_quarantine(tmp_path: Path) -> None:
    settings = load_settings(DEVICE_DIR / "device.yaml")
    pfile = tmp_path / "actions.json"
    logger = EventLogger(tmp_path / "events.jsonl", sensor_id="pi", device_id="ip-camera", device_ip="10.0.0.6")
    device = CameraDevice(settings, logger, action_policy=ActionPolicyStore(pfile))
    sid = device._create_session("10.0.0.50")

    pfile.write_text(
        json.dumps({"reset_nonce": 0, "actions": {"10.0.0.50": {"action": "deny_auth", "expires_at": "2099-01-01T00:00:00Z"}}}),
        encoding="utf-8",
    )
    login_locked = device._dispatch_http(
        "10.0.0.50", 40001, "c1", "POST", "/login", {}, b"username=admin&password=camera123"
    )
    assert b"423 Locked" in login_locked

    pfile.write_text(
        json.dumps({"reset_nonce": 0, "actions": {"10.0.0.50": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
        encoding="utf-8",
    )
    read_ok = device._dispatch_http("10.0.0.50", 40002, "c2", "GET", "/snapshot.jpg", {"cookie": f"CAM_SID={sid}"}, b"")
    assert b"200 OK" in read_ok
    write_ro = device._dispatch_http(
        "10.0.0.50", 40003, "c3", "POST", "/settings", {"cookie": f"CAM_SID={sid}"}, b"device_name=X"
    )
    assert b"403 Forbidden" in write_ro

    pfile.write_text(
        json.dumps({"reset_nonce": 0, "actions": {"10.0.0.50": {"action": "quarantine", "expires_at": "2099-01-01T00:00:00Z"}}}),
        encoding="utf-8",
    )
    q_resp = device._dispatch_http("10.0.0.50", 40004, "c4", "GET", "/", {}, b"")
    assert b"503 Service Unavailable" in q_resp
