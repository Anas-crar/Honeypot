"""Outbound-only TRAPSIG sensor agent (runs identically on Pi and Sensor VMs)."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import signal
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

CONFIG_PATH = Path(os.environ.get("TRAPSIG_SENSOR_CONFIG", "/etc/trapsig/sensor.json"))
STATE_DIR = Path(os.environ.get("TRAPSIG_STATE_DIR", "/var/lib/trapsig"))
LOG_DIR = Path(os.environ.get("TRAPSIG_LOG_DIR", "/var/log/trapsig"))
CONTAINER_NAME = "trapsig-device"
DOCKER_NET = "trapsig-device"
DOCKER_BRIDGE = "br-trapsig"
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


def run_cmd(args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, check=check, capture_output=True, text=True)


def detect_lab_ip(iface: str) -> str:
    res = run_cmd(["ip", "-4", "-j", "addr", "show", "dev", iface], check=False)
    if res.returncode != 0 or not res.stdout.strip():
        return ""
    data = json.loads(res.stdout)
    for entry in data:
        for addr in entry.get("addr_info", []):
            ip = str(addr.get("local", ""))
            if ip and not ip.startswith("169.254."):
                return ip
    return ""


def detect_lab_mac(iface: str) -> str:
    res = run_cmd(["ip", "-j", "link", "show", "dev", iface], check=False)
    if res.returncode != 0 or not res.stdout.strip():
        return ""
    data = json.loads(res.stdout)
    for entry in data:
        mac = str(entry.get("address", "")).strip()
        if mac:
            return mac
    return ""


def read_memory_mb() -> tuple[int, int]:
    info: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            key = parts[0].rstrip(":")
            if parts[1].isdigit():
                info[key] = int(parts[1]) // 1024
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", 0)
    return total, max(0, total - avail)


def sync_host_hostname(iface: str, target_hostname: str) -> None:
    """Keep the sensor OS/DHCP hostname aligned with the running device's hostname."""
    host = target_hostname.strip()
    if not host or not HOSTNAME_RE.match(host):
        return
    current = platform.node().split(".")[0]
    if current == host:
        return
    run_cmd(["hostnamectl", "set-hostname", host], check=False)
    hosts_path = Path("/etc/hosts")
    if hosts_path.exists():
        lines = hosts_path.read_text(encoding="utf-8").splitlines()
        new_lines = [ln for ln in lines if not ln.startswith("127.0.1.1")]
        new_lines.append(f"127.0.1.1\t{host}")
        hosts_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    # Configure NetworkManager or dhclient DHCP Option 12 hostname without tearing down SSH.
    nm_chk = run_cmd(["systemctl", "is-active", "NetworkManager"], check=False)
    if nm_chk.returncode == 0:
        nm_conf = Path("/etc/NetworkManager/conf.d/99-trapsig-hostname.conf")
        nm_conf.parent.mkdir(parents=True, exist_ok=True)
        nm_conf.write_text(f"[ipv4]\ndhcp-hostname={host}\n", encoding="utf-8")
        run_cmd(["nmcli", "general", "reload", "conf"], check=False)
        run_cmd(["nmcli", "device", "reapply", iface], check=False)
    elif shutil.which("dhcpcd"):
        run_cmd(["dhcpcd", "-n", iface], check=False)
    elif shutil.which("dhclient"):
        run_cmd(["dhclient", "-1", iface], check=False)


def ensure_central_hosts_entry(cfg: dict[str, Any]) -> None:
    """Restore central.trapsig.internal mapping if OS boot hooks (e.g. cloud-init) reset /etc/hosts."""
    central_ip = str(cfg.get("central_ip", "")).strip()
    if not central_ip:
        return
    hosts_path = Path("/etc/hosts")
    lines = hosts_path.read_text(encoding="utf-8").splitlines() if hosts_path.exists() else []
    target = f"{central_ip} central.trapsig.internal"
    if target in lines:
        return
    new_lines = [ln for ln in lines if "central.trapsig.internal" not in ln.split()]
    new_lines.append(target)
    hosts_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


def ensure_filebeat_direct_ingest(cfg: dict[str, Any]) -> None:
    """Migrate legacy :5044 Filebeat configs to authenticated direct :8443 ingest."""
    fb_path = Path("/etc/filebeat/filebeat.yml")
    if not fb_path.exists():
        return
    content = fb_path.read_text(encoding="utf-8")
    if ":5044" not in content and "__SENSOR_AUTH__" not in content:
        return
    url = cfg["central_url"].rstrip("/") + "/install/sensor/filebeat.yml"
    ctx = ssl.create_default_context(cafile=cfg["ca_crt"])
    with urllib.request.urlopen(urllib.request.Request(url), context=ctx, timeout=5) as resp:
        tpl = resp.read().decode("utf-8")
    rendered = tpl.replace("__SENSOR_AUTH__", f"{cfg['sensor_id']}:{cfg['token']}")
    fb_path.write_text(rendered, encoding="utf-8")
    fb_path.chmod(0o600)
    run_cmd(["systemctl", "restart", "filebeat"], check=False)


def ensure_isolation_network(cfg: dict[str, Any] | None = None) -> None:
    inspect = run_cmd(["docker", "network", "inspect", DOCKER_NET], check=False)
    if inspect.returncode != 0:
        run_cmd([
            "docker", "network", "create",
            "--driver", "bridge",
            "--subnet", "172.28.0.0/24",
            "-o", f"com.docker.network.bridge.name={DOCKER_BRIDGE}",
            DOCKER_NET,
        ])

    rules = [
        ("DOCKER-USER", ["-i", DOCKER_BRIDGE, "-j", "DROP"], 1),
        ("DOCKER-USER", ["-i", DOCKER_BRIDGE, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"], 1),
        ("INPUT", ["-i", DOCKER_BRIDGE, "-j", "DROP"], 1),
        ("INPUT", ["-i", DOCKER_BRIDGE, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"], 1),
    ]
    for chain, spec, pos in rules:
        chk = run_cmd(["iptables", "-C", chain, *spec], check=False)
        if chk.returncode != 0:
            run_cmd(["iptables", "-I", chain, str(pos), *spec])

    if cfg:
        iface = str(cfg.get("lab_iface", "")).strip()
        main_pc = str(cfg.get("main_pc_ip", "")).strip()
        ssh_rules: list[list[str]] = []
        if iface == "wlan0" and main_pc:
            ssh_rules = [
                ["-i", "wlan0", "-p", "tcp", "--dport", "22", "-s", main_pc, "-j", "ACCEPT"],
                ["-i", "wlan0", "-p", "tcp", "--dport", "22", "-j", "REJECT", "--reject-with", "tcp-reset"],
            ]
        elif iface == "enp0s3":
            ssh_rules = [
                ["-i", "enp0s3", "-p", "tcp", "--dport", "22", "-j", "REJECT", "--reject-with", "tcp-reset"],
            ]
        for spec in ssh_rules:
            chk = run_cmd(["iptables", "-C", "INPUT", *spec], check=False)
            if chk.returncode != 0:
                run_cmd(["iptables", "-A", "INPUT", *spec], check=False)


def running_device_info() -> tuple[str | None, str]:
    res = run_cmd(
        ["docker", "inspect", "-f", "{{.State.Running}}|{{index .Config.Labels \"trapsig.device\"}}", CONTAINER_NAME],
        check=False,
    )
    if res.returncode != 0:
        return None, "stopped"
    parts = res.stdout.strip().split("|", 1)
    is_running = parts[0].lower() == "true"
    dev = parts[1] if len(parts) > 1 and parts[1] else None
    return dev, ("running" if is_running else "stopped")


def write_actions_file(
    actions: list[dict[str, Any]],
    *,
    reset_nonce: int,
    supported_actions: set[str],
    protected_ips: set[str],
) -> tuple[list[str], list[str]]:
    """Persist non-expired supported per-IP policies atomically inside a mounted policy directory."""
    policy_dir = STATE_DIR / "policy"
    policy_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(policy_dir, 0o755)
    path = policy_dir / "actions.json"
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000000Z"
    policy_map: dict[str, dict[str, str]] = {}
    applied_ids: list[str] = []
    unsupported_ids: list[str] = []

    for item in actions:
        aid = str(item.get("action_id", ""))
        src_ip = str(item.get("src_ip", "")).strip()
        act = str(item.get("action", "observe")).strip().lower()
        exp = str(item.get("expires_at", ""))
        if not aid or not src_ip or exp <= now_iso:
            continue
        if src_ip in protected_ips:
            continue
        if act not in supported_actions and act != "observe":
            unsupported_ids.append(aid)
            continue
        policy_map[src_ip] = {"action": act, "expires_at": exp}
        applied_ids.append(aid)

    payload = json.dumps({"reset_nonce": int(reset_nonce), "actions": policy_map}, sort_keys=True)
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    if payload != existing:
        tmp = policy_dir / "actions.json.tmp"
        tmp.write_text(payload, encoding="utf-8")
        tmp.chmod(0o644)
        os.replace(tmp, path)
    return applied_ids, unsupported_ids


def start_device_container(
    sensor_id: str,
    device_id: str,
    lab_ip: str,
    lab_mac: str,
    iface: str,
    settings: dict[str, Any],
    protected_ips: set[str] | None = None,
) -> None:
    ensure_isolation_network()
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(LOG_DIR, 1000, 1000)
    os.chmod(LOG_DIR, 0o755)

    eff = dict(settings)
    if lab_mac:
        eff["device_mac"] = lab_mac

    settings_file = STATE_DIR / "effective_settings.yaml"
    settings_file.write_text(yaml.safe_dump(eff, sort_keys=False), encoding="utf-8")

    policy_dir = STATE_DIR / "policy"
    policy_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(policy_dir, 0o755)
    actions_file = policy_dir / "actions.json"
    if not actions_file.exists():
        actions_file.write_text(json.dumps({"reset_nonce": 0, "actions": {}}), encoding="utf-8")
    actions_file.chmod(0o644)

    prot_list = ",".join(sorted({"127.0.0.1", lab_ip} | set(protected_ips or set()) - {""}))

    sync_host_hostname(iface, str(eff.get("hostname", "")))

    run_cmd(["docker", "rm", "-f", CONTAINER_NAME], check=False)

    cmd = [
        "docker", "run", "-d",
        "--name", CONTAINER_NAME,
        "--restart", "unless-stopped",
        "--network", DOCKER_NET,
        "--dns", "127.0.0.1",
        "--cap-drop", "ALL",
        "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
        "--label", f"trapsig.device={device_id}",
        "-v", f"{settings_file}:/app/effective_settings.yaml:ro",
        "-v", f"{policy_dir}:/app/policy:ro",
        "-e", "TRAPSIG_ACTIONS_FILE=/app/policy/actions.json",
        "-e", f"TRAPSIG_PROTECTED_IPS={prot_list}",
        "-v", f"{LOG_DIR}:/var/log/trapsig",
        "-e", "TRAPSIG_SETTINGS_FILE=/app/effective_settings.yaml",
        "-e", f"TRAPSIG_SENSOR_ID={sensor_id}",
        "-e", f"TRAPSIG_DEVICE_IP={lab_ip}",
        "-e", f"TRAPSIG_DEVICE_MAC={eff.get('device_mac', '')}",
        "-e", "TRAPSIG_LOG_FILE=/var/log/trapsig/events.jsonl",
    ]
    for svc in eff.get("services", []):
        port = int(svc["port"])
        proto = str(svc.get("transport", "tcp")).lower()
        cmd.extend(["-p", f"{lab_ip}:{port}:{port}/{proto}"])

    cmd.append(f"trapsig/{device_id}:latest")
    run_cmd(cmd)


def stop_device_container() -> None:
    run_cmd(["docker", "rm", "-f", CONTAINER_NAME], check=False)
    settings_file = STATE_DIR / "effective_settings.yaml"
    if settings_file.exists():
        settings_file.unlink()
    actions_file = STATE_DIR / "policy" / "actions.json"
    if actions_file.exists():
        actions_file.write_text(json.dumps({"reset_nonce": 0, "actions": {}}), encoding="utf-8")


def ensure_device_image(cfg: dict[str, Any], device_id: str, hb_payload: dict[str, Any]) -> None:
    """Download and build missing trapsig/<device_id>:latest dynamically when swapping devices."""
    tag = f"trapsig/{device_id}:latest"
    chk = run_cmd(["docker", "image", "inspect", tag], check=False)
    if chk.returncode == 0:
        return

    try:
        post_heartbeat(cfg, {**hb_payload, "running_device": None, "device_status": "building"})
    except Exception:
        pass

    dev_dir = Path("/opt/trapsig/devices") / device_id
    tmp_tar = Path("/tmp") / f"{device_id}.tar.gz"
    url = cfg["central_url"].rstrip("/") + f"/install/devices/{device_id}.tar.gz"
    ctx = ssl.create_default_context(cafile=cfg["ca_crt"])
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        tmp_tar.write_bytes(resp.read())

    if dev_dir.exists():
        shutil.rmtree(dev_dir)
    dev_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tmp_tar, mode="r:gz") as tar:
        tar.extractall(dev_dir, filter="data")
    tmp_tar.unlink(missing_ok=True)

    run_cmd(["docker", "build", "-t", tag, "-f", str(dev_dir / "service" / "Dockerfile"), str(dev_dir)])


def post_heartbeat(cfg: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    url = cfg["central_url"].rstrip("/") + "/api/sensors/heartbeat"
    ctx = ssl.create_default_context(cafile=cfg["ca_crt"])
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {cfg['token']}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def settings_digest(device_id: str | None, lab_ip: str, lab_mac: str, settings: dict[str, Any] | None) -> str:
    blob = json.dumps({"d": device_id, "ip": lab_ip, "mac": lab_mac, "s": settings}, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def main() -> int:
    if not CONFIG_PATH.exists():
        print(f"Missing sensor config: {CONFIG_PATH}", file=sys.stderr)
        return 1
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    sensor_id = cfg["sensor_id"]
    iface = cfg["lab_iface"]
    arch = "arm64" if platform.machine() in ("aarch64", "arm64") else "amd64"

    stop_flag = False

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    applied_digest = ""
    fb_checked = False
    pending_applied_ids: list[str] = []
    pending_unsupported_ids: list[str] = []
    confirmed_reset_nonce = 0
    while not stop_flag:
        try:
            ensure_isolation_network(cfg)
            ensure_central_hosts_entry(cfg)
            if not fb_checked:
                ensure_filebeat_direct_ingest(cfg)
                fb_checked = True
        except Exception as exc:
            print(f"Network/hosts setup warning: {exc}", file=sys.stderr)
        lab_ip = detect_lab_ip(iface)
        lab_mac = detect_lab_mac(iface)
        mem_total, mem_used = read_memory_mb()
        cur_dev, cur_status = running_device_info()
        hb_payload = {
            "sensor_id": sensor_id,
            "lab_ip": lab_ip,
            "lab_mac": lab_mac,
            "arch": arch,
            "memory_total_mb": mem_total,
            "memory_used_mb": mem_used,
            "running_device": cur_dev,
            "device_status": cur_status,
            "applied_action_ids": pending_applied_ids,
            "unsupported_action_ids": pending_unsupported_ids,
            "confirmed_reset_nonce": confirmed_reset_nonce,
        }
        try:
            resp = post_heartbeat(cfg, hb_payload)
            desired = resp.get("desired_device")
            settings = resp.get("settings")
            central_ip = str(cfg.get("central_ip", "")).strip()
            protected = {p for p in ("127.0.0.1", central_ip, lab_ip) if p}
            if desired and settings and lab_ip:
                sup_set = set(settings.get("supported_actions") or ["observe"]) | {"observe"}
                want_digest = settings_digest(desired, lab_ip, lab_mac, settings)
                if cur_dev != desired or cur_status != "running" or want_digest != applied_digest:
                    if cur_dev and cur_dev != desired:
                        stop_device_container()
                    ensure_device_image(cfg, desired, hb_payload)
                    start_device_container(sensor_id, desired, lab_ip, lab_mac, iface, settings, protected_ips=protected)
                    applied_digest = want_digest
                srv_nonce = int(resp.get("reset_nonce") or 0)
                pending_applied_ids, pending_unsupported_ids = write_actions_file(
                    resp.get("active_actions") or [],
                    reset_nonce=srv_nonce,
                    supported_actions=sup_set,
                    protected_ips=protected,
                )
                confirmed_reset_nonce = srv_nonce
            elif not desired and cur_dev is not None:
                stop_device_container()
                applied_digest = ""
                pending_applied_ids = []
                pending_unsupported_ids = []
        except subprocess.CalledProcessError as exc:
            err_tail = (exc.stderr or "").strip().splitlines()[-3:]
            print(f"Heartbeat/reconcile error: {exc} | {' '.join(err_tail)}", file=sys.stderr)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"Heartbeat/reconcile error: {exc}", file=sys.stderr)
        time.sleep(2.5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
