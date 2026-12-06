"""Cowrie runtime configuration generator and JSONL event mapper for SSH/Telnet devices."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from _shared.device_base import EventLogger

DEFAULT_RUNTIME_DIR = Path("/tmp/cowrie")


def generate_ssh_host_keys(state_dir: Path) -> None:
    """Create unique per-container SSH RSA and Ed25519 keys so default Cowrie keys are never used."""
    state_dir.mkdir(parents=True, exist_ok=True)
    rsa_path = state_dir / "ssh_host_rsa_key"
    ed_path = state_dir / "ssh_host_ed25519_key"
    if not rsa_path.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rsa_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.OpenSSH,
                serialization.NoEncryption(),
            )
        )
        rsa_path.chmod(0o600)
    if not ed_path.exists():
        ed = ed25519.Ed25519PrivateKey.generate()
        ed_path.write_bytes(
            ed.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.OpenSSH,
                serialization.NoEncryption(),
            )
        )
        ed_path.chmod(0o600)


def write_cowrie_config(
    settings: dict[str, Any],
    device_ip: str,
    runtime_dir: Path = DEFAULT_RUNTIME_DIR,
) -> tuple[Path, Path, Path]:
    """Write Cowrie cfg, userdb, custom /etc/hosts + /proc/version, and txtcmds inside /tmp."""
    etc_dir = runtime_dir / "etc"
    log_dir = runtime_dir / "log"
    state_dir = runtime_dir / "lib"
    dl_dir = runtime_dir / "downloads"
    contents_dir = etc_dir / "contents"
    txtcmds_dir = etc_dir / "txtcmds"
    for d in (etc_dir, log_dir, state_dir, dl_dir, contents_dir / "etc", contents_dir / "proc", txtcmds_dir / "bin"):
        d.mkdir(parents=True, exist_ok=True)

    hostname = str(settings.get("hostname", "device")).strip() or "device"
    vendor = str(settings.get("vendor", "Embedded"))
    model = str(settings.get("model", "Unit"))
    firmware = str(settings.get("firmware", "1.0.0"))
    serial = str(settings.get("serial", "00000"))

    cowrie_opts = settings.get("cowrie", {})
    enable_ssh = bool(cowrie_opts.get("ssh_enabled", False))
    enable_telnet = bool(cowrie_opts.get("telnet_enabled", False))
    ssh_port = int(cowrie_opts.get("ssh_port", 22))
    telnet_port = int(cowrie_opts.get("telnet_port", 23))
    ssh_version = str(cowrie_opts.get("ssh_version", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"))
    kernel_ver = str(cowrie_opts.get("kernel_version", "5.15.0-94-generic"))
    kernel_build = str(cowrie_opts.get("kernel_build", "#1 SMP Debian 5.15.143-1"))
    arch = str(cowrie_opts.get("arch", "x86_64"))
    ciphers = str(
        cowrie_opts.get(
            "ciphers",
            "aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr",
        )
    )
    kex = str(
        cowrie_opts.get(
            "kex",
            "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256",
        )
    )

    if enable_ssh:
        generate_ssh_host_keys(state_dir)

    # Strip Cowrie's default 'svr04' /proc and /etc/hosts entries.
    (contents_dir / "etc" / "hosts").write_text(
        f"127.0.0.1 localhost\n{device_ip} {hostname}\n",
        encoding="utf-8",
    )
    (contents_dir / "proc" / "version").write_text(
        f"Linux version {kernel_ver} ({hostname}) {kernel_build} {arch}\n",
        encoding="utf-8",
    )
    (contents_dir / "etc" / "issue").write_text(
        f"{vendor} {model} ({firmware})\n",
        encoding="utf-8",
    )
    (contents_dir / "etc" / "device-info").write_text(
        f"VENDOR={vendor}\nMODEL={model}\nFIRMWARE={firmware}\nSERIAL={serial}\nHOSTNAME={hostname}\n",
        encoding="utf-8",
    )
    (txtcmds_dir / "bin" / "hostname").write_text(f"{hostname}\n", encoding="utf-8")

    userdb_path = etc_dir / "userdb.txt"
    creds = settings.get("credentials", {})
    username = str(creds.get("username", "admin")).replace(":", "")
    password = str(creds.get("password", "admin")).replace(":", "")
    userdb_path.write_text(
        f"{username}:passwd:{password}\n",
        encoding="utf-8",
    )

    json_log_path = log_dir / "cowrie.json"
    cfg_path = etc_dir / "cowrie.cfg"
    cfg_text = "\n".join([
        "[honeypot]",
        f"hostname = {hostname}",
        f"log_path = {log_dir}",
        f"state_path = {state_dir}",
        f"download_path = {dl_dir}",
        "download_limit_size = 65536",
        f"contents_path = {contents_dir}",
        f"txtcmds_path = {txtcmds_dir}",
        f"userdb_file = {userdb_path}",
        "fake_addr = " + device_ip,
        "",
        "[shell]",
        "kernel_name = Linux",
        f"kernel_version = {kernel_ver}",
        f"kernel_build_string = {kernel_build}",
        f"hardware_platform = {arch}",
        "operating_system = GNU/Linux",
        "",
        "[ssh]",
        f"enabled = {'true' if enable_ssh else 'false'}",
        f"listen_endpoints = tcp:{ssh_port}:interface=0.0.0.0",
        f"version = {ssh_version}",
        f"rsa_public_key = {state_dir}/ssh_host_rsa_key.pub",
        f"rsa_private_key = {state_dir}/ssh_host_rsa_key",
        f"ed25519_public_key = {state_dir}/ssh_host_ed25519_key.pub",
        f"ed25519_private_key = {state_dir}/ssh_host_ed25519_key",
        f"ciphers = {ciphers}",
        f"kex = {kex}",
        "",
        "[telnet]",
        f"enabled = {'true' if enable_telnet else 'false'}",
        f"listen_endpoints = tcp:{telnet_port}:interface=0.0.0.0",
        "",
        "[output_jsonlog]",
        "enabled = true",
        f"logfile = {json_log_path}",
        "",
    ])
    cfg_path.write_text(cfg_text, encoding="utf-8")
    return cfg_path, userdb_path, json_log_path


def map_cowrie_event(
    rec: dict[str, Any],
    *,
    logger: EventLogger,
    default_dst_port: int,
    default_protocol: str,
) -> dict[str, Any] | None:
    """Translate a single Cowrie JSON log record into TRAPSIG Schema v1.0 and unlink downloads."""
    ev_id = str(rec.get("eventid", ""))
    src_ip = str(rec.get("src_ip", "")).strip()
    if not ev_id or not src_ip:
        return None
    src_port = int(rec.get("src_port") or 0)
    dst_port = int(rec.get("dst_port") or default_dst_port)
    protocol = str(rec.get("protocol") or default_protocol)
    session = str(rec.get("session") or "cowrie")
    event_time = str(rec.get("timestamp") or "")

    # Discard any downloaded payload immediately after SHA-256 logging per Section 8.1.
    outfile = rec.get("outfile")
    if isinstance(outfile, str) and outfile.startswith("/tmp/"):
        p = Path(outfile)
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass

    if ev_id == "cowrie.session.connect":
        return logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp",
            protocol=protocol, connection_id=session, event_type="connect", outcome="success",
            event_time=event_time or None,
        )
    if ev_id == "cowrie.session.closed":
        return logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp",
            protocol=protocol, connection_id=session, event_type="disconnect", outcome="unknown",
            event_time=event_time or None,
        )
    if ev_id in ("cowrie.login.success", "cowrie.login.failed"):
        return logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp",
            protocol=protocol, connection_id=session, event_type="auth_attempt",
            outcome="success" if ev_id.endswith(".success") else "failure",
            username=str(rec.get("username", "")),
            password=str(rec.get("password", "")),
            event_time=event_time or None,
        )
    if ev_id == "cowrie.command.input":
        return logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp",
            protocol=protocol, connection_id=session, event_type="command", outcome="success",
            command=str(rec.get("input", "")),
            event_time=event_time or None,
        )
    if ev_id == "cowrie.session.file_download":
        shasum = str(rec.get("shasum", ""))
        url = str(rec.get("url", ""))
        return logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp",
            protocol=protocol, connection_id=session, event_type="download_attempt", outcome="success",
            path=url, details=f"sha256={shasum}" if shasum else None,
            event_time=event_time or None,
        )
    if ev_id == "cowrie.session.file_upload":
        shasum = str(rec.get("shasum", ""))
        filename = str(rec.get("filename", ""))
        return logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp",
            protocol=protocol, connection_id=session, event_type="upload_attempt", outcome="success",
            path=filename, details=f"sha256={shasum}" if shasum else None,
            event_time=event_time or None,
        )
    return None


def tail_cowrie_json_file(
    json_path: Path,
    offset: int,
    *,
    logger: EventLogger,
    default_dst_port: int,
    default_protocol: str,
) -> int:
    """Incrementally read new JSONL records from Cowrie and advance byte offset safely."""
    if not json_path.exists():
        return offset
    try:
        size = json_path.stat().st_size
        if size < offset:
            offset = 0
        with json_path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            while True:
                line = fh.readline()
                if not line:
                    break
                offset = fh.tell()
                stripped = line.strip()
                if not stripped:
                    continue
                rec = json.loads(stripped)
                map_cowrie_event(
                    rec,
                    logger=logger,
                    default_dst_port=default_dst_port,
                    default_protocol=default_protocol,
                )
    except Exception:
        pass
    return offset


def start_cowrie_process(cfg_path: Path) -> subprocess.Popen[bytes] | None:
    """Launch Cowrie Twisted process using generated cfg inside /tmp/cowrie."""
    twistd = shutil.which("twistd") or "/cowrie/cowrie-env/bin/twistd"
    if not Path(twistd).exists():
        return None
    env = dict(os.environ)
    env["COWRIE_CONFIG"] = str(cfg_path)
    runtime_root = cfg_path.parent.parent
    pid_file = runtime_root / "cowrie.pid"
    return subprocess.Popen(
        [str(twistd), "--nodaemon", "--pidfile", str(pid_file), "-l", "-", "cowrie"],
        cwd=str(runtime_root),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
