"""Automated Stage 9 security, realism, isolation, and hygiene verification across all 16 devices and Central."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEVICES_DIR = REPO_ROOT / "devices"
sys.path.insert(0, str(DEVICES_DIR))

from _shared.device_base import render_html  # noqa: E402

EXPECTED_16_DEVICES = {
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

FORBIDDEN_ATTACKER_TELLS = (
    "honeypot",
    "trapsig",
    "cowrie",
    "conpot",
    "hikvision",
    "dahua",
    "siemens",
    "synology",
    "allen-bradley",
    "rockwell",
    "tp-link",
    "netgear",
)


def test_all_16_devices_layout_non_root_and_zero_tells() -> None:
    found = {p.name for p in DEVICES_DIR.iterdir() if p.is_dir() and not p.name.startswith("_")}
    assert EXPECTED_16_DEVICES == found

    for dev_id in sorted(EXPECTED_16_DEVICES):
        d = DEVICES_DIR / dev_id
        for req in ("device.yaml", "README.md", "service/app.py", "service/Dockerfile", "service/requirements.txt", "tests"):
            assert (d / req).exists(), f"{dev_id} missing {req}"

        cfg = yaml.safe_load((d / "device.yaml").read_text(encoding="utf-8"))
        assert cfg["id"] == dev_id
        assert set(cfg["requirements"]["arches"]) >= {"amd64", "arm64"}
        assert cfg["limits"]["max_body_bytes"] <= 65536
        assert cfg["limits"]["max_conns_per_ip"] <= 50

        dockerfile = (d / "service" / "Dockerfile").read_text(encoding="utf-8")
        assert "-u 1000" in dockerfile, f"{dev_id} Dockerfile must create UID 1000 user"
        assert "\nUSER " in dockerfile and "USER root" not in dockerfile, f"{dev_id} Dockerfile must drop root privileges"

        for key in ("vendor", "model", "hostname", "serial", "firmware"):
            val = str(cfg.get(key, "")).lower()
            for tell in FORBIDDEN_ATTACKER_TELLS:
                assert tell not in val, f"{dev_id} device.yaml.{key} contains tell '{tell}'"

        web_dir = d / "web"
        if web_dir.is_dir():
            for html_file in web_dir.glob("*.html"):
                low = html_file.read_text(encoding="utf-8").lower()
                for tell in FORBIDDEN_ATTACKER_TELLS:
                    assert tell not in low, f"{dev_id}/{html_file.name} contains tell '{tell}'"


def test_central_management_isolation_and_sensor_container_hardening() -> None:
    compose = yaml.safe_load((REPO_ROOT / "central" / "docker-compose.yml").read_text(encoding="utf-8"))
    svcs = compose["services"]

    assert svcs["elasticsearch"]["ports"] == ["127.0.0.1:9200:9200"]
    assert svcs["admin-api"]["ports"] == ["192.168.56.10:8000:8000"]
    assert svcs["web"]["ports"] == ["192.168.56.10:3000:3000"]
    assert svcs["sensor-api"]["ports"] == ["0.0.0.0:8443:8443"]

    agent_src = (REPO_ROOT / "sensor" / "agent.py").read_text(encoding="utf-8")
    for flag in ('"--dns", "127.0.0.1"', '"--cap-drop", "ALL"', '"--read-only"'):
        assert flag in agent_src, f"sensor/agent.py missing container hardening flag {flag}"


def test_no_secrets_keys_or_lab_pack_tracked_in_git() -> None:
    res = subprocess.run(
        ["git", "ls-files"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    tracked = {line.strip() for line in res.stdout.splitlines() if line.strip()}
    for forbidden in ("lab.json", "actions.json"):
        assert forbidden not in tracked
    for path in tracked:
        assert not path.endswith((".key", ".pem", ".crt")), f"Certificate/key tracked in git: {path}"


def test_device_html_renderer_escapes_untrusted_xss_input() -> None:
    tpl = DEVICES_DIR / "ip-camera" / "web" / "status.html"
    rendered = render_html(
        tpl,
        {
            "VENDOR": "Kestrel Vision",
            "MODEL": "KV-240HD",
            "FIRMWARE": "2.4.1",
            "SERIAL": "KV240-1",
            "HOSTNAME": "<script>alert(1)</script>",
            "DEVICE_IP": "10.113.137.120",
            "DEVICE_NAME": "<img src=x onerror=alert(2)>",
            "OSD_LABEL": "GATE",
            "RESOLUTION": "1920x1080",
            "FPS": "25",
            "BITRATE": "2048",
            "NTP_SERVER": "time.kestrel.local",
            "UPTIME": "00:01:00",
        },
    ).decode("utf-8")
    assert "<script>alert(1)</script>" not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "<img src=x onerror=alert(2)>" not in rendered
    assert "&lt;img src=x onerror=alert(2)&gt;" in rendered
