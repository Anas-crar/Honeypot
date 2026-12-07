"""Interpretable session-level feature extraction for Stage 6 ML and anomaly models."""

from __future__ import annotations

from typing import Any

STAGE_CLASSES: tuple[str, ...] = ("benign", "recon", "credentials", "intrusion", "manipulation")

SENSITIVE_PATH_NEEDLES: tuple[str, ...] = (
    "/admin",
    "/cgi-bin",
    "/api/system",
    "/onvif",
    "/.env",
    "/wp-",
    "/shell",
)

FEATURE_SPECS: tuple[tuple[str, str], ...] = (
    ("total_events", "Total events in session"),
    ("duration_seconds", "Session duration (s)"),
    ("events_per_second", "Event rate (events/s)"),
    ("distinct_ports", "Distinct destination ports"),
    ("distinct_devices", "Distinct target devices"),
    ("distinct_protocols", "Distinct protocols"),
    ("distinct_paths", "Distinct request paths"),
    ("distinct_usernames", "Distinct usernames tried"),
    ("failed_logins", "Failed login attempts"),
    ("successful_logins", "Successful logins"),
    ("failed_login_ratio", "Failed login ratio"),
    ("commands_count", "Shell / protocol commands"),
    ("reads_count", "Protocol read operations"),
    ("writes_count", "Write / state change operations"),
    ("uploads_count", "Firmware / file upload attempts"),
    ("downloads_count", "Payload download attempts"),
    ("reboots_count", "Device reboot requests"),
    ("setting_changes_count", "Device setting changes"),
    ("http_requests_count", "HTTP requests"),
    ("http_failure_count", "Failed HTTP requests"),
    ("sensitive_http_probes", "Sensitive admin/CGI HTTP probes"),
    ("rtsp_requests_count", "RTSP stream probes"),
    ("modbus_reads_count", "Modbus read operations"),
    ("modbus_writes_count", "Modbus coil/register writes"),
    ("redis_reads_count", "Redis read/info probes"),
    ("redis_writes_count", "Redis write operations"),
    ("ftp_commands_count", "FTP commands"),
)

FEATURE_NAMES: tuple[str, ...] = tuple(name for name, _ in FEATURE_SPECS)
FEATURE_LABELS: dict[str, str] = dict(FEATURE_SPECS)


def extract_session_feature_dict(session: dict[str, Any]) -> dict[str, float]:
    """Compute a deterministic dict of numeric behavioural features for one session."""
    events: list[dict[str, Any]] = list(session.get("events") or [])
    base = dict(session.get("features") or {})

    total_events = float(base.get("total_events", len(events)))
    duration = max(0.0, float(session.get("duration_seconds", 0.0)))
    events_per_second = round(total_events / max(duration, 1.0), 4)

    ports = {ev.get("dst_port") for ev in events if ev.get("dst_port") is not None}
    devices = {ev.get("device_id") for ev in events if ev.get("device_id")}
    protocols = {ev.get("protocol") for ev in events if ev.get("protocol")}
    paths = {str(ev.get("path")) for ev in events if ev.get("path")}
    usernames = {str(ev.get("username")).strip().lower() for ev in events if str(ev.get("username") or "").strip()}

    failed_logins = float(
        base.get(
            "failed_logins",
            sum(1 for ev in events if ev.get("event_type") == "auth_attempt" and ev.get("outcome") == "failure"),
        )
    )
    successful_logins = float(
        base.get(
            "successful_logins",
            sum(1 for ev in events if ev.get("event_type") == "auth_attempt" and ev.get("outcome") == "success"),
        )
    )
    auth_total = failed_logins + successful_logins
    failed_login_ratio = round(failed_logins / auth_total, 4) if auth_total > 0 else 0.0

    http_failure_count = sum(
        1 for ev in events if ev.get("protocol") == "http" and ev.get("outcome") == "failure"
    )
    sensitive_http_probes = sum(
        1
        for ev in events
        if ev.get("protocol") == "http"
        and any(needle in str(ev.get("path") or "").lower() for needle in SENSITIVE_PATH_NEEDLES)
    )
    rtsp_requests_count = sum(1 for ev in events if ev.get("protocol") == "rtsp")
    reads_count = sum(1 for ev in events if ev.get("event_type") == "read")
    redis_reads_count = sum(1 for ev in events if ev.get("protocol") == "redis" and ev.get("event_type") == "read")
    ftp_commands_count = sum(
        1
        for ev in events
        if ev.get("protocol") == "ftp"
        and ev.get("event_type") in ("command", "read", "write", "download_attempt", "upload_attempt")
    )

    return {
        "total_events": total_events,
        "duration_seconds": round(duration, 4),
        "events_per_second": events_per_second,
        "distinct_ports": float(base.get("distinct_ports", len(ports))),
        "distinct_devices": float(base.get("distinct_devices", len(devices))),
        "distinct_protocols": float(base.get("distinct_protocols", len(protocols))),
        "distinct_paths": float(len(paths)),
        "distinct_usernames": float(len(usernames)),
        "failed_logins": failed_logins,
        "successful_logins": successful_logins,
        "failed_login_ratio": failed_login_ratio,
        "commands_count": float(base.get("commands_count", sum(1 for ev in events if ev.get("event_type") == "command"))),
        "reads_count": float(reads_count),
        "writes_count": float(base.get("writes_count", sum(1 for ev in events if ev.get("event_type") == "write"))),
        "uploads_count": float(
            base.get("uploads_count", sum(1 for ev in events if ev.get("event_type") == "upload_attempt"))
        ),
        "downloads_count": float(
            base.get("downloads_count", sum(1 for ev in events if ev.get("event_type") == "download_attempt"))
        ),
        "reboots_count": float(base.get("reboots_count", sum(1 for ev in events if ev.get("event_type") == "reboot"))),
        "setting_changes_count": float(
            base.get("setting_changes_count", sum(1 for ev in events if ev.get("event_type") == "setting_change"))
        ),
        "http_requests_count": float(
            base.get("http_requests_count", sum(1 for ev in events if ev.get("event_type") == "http_request"))
        ),
        "http_failure_count": float(http_failure_count),
        "sensitive_http_probes": float(sensitive_http_probes),
        "rtsp_requests_count": float(rtsp_requests_count),
        "modbus_reads_count": float(
            base.get(
                "modbus_reads_count",
                sum(1 for ev in events if ev.get("protocol") == "modbus" and ev.get("event_type") == "read"),
            )
        ),
        "modbus_writes_count": float(
            base.get(
                "modbus_writes_count",
                sum(1 for ev in events if ev.get("protocol") == "modbus" and ev.get("event_type") == "write"),
            )
        ),
        "redis_reads_count": float(redis_reads_count),
        "redis_writes_count": float(
            base.get(
                "redis_writes_count",
                sum(1 for ev in events if ev.get("protocol") == "redis" and ev.get("event_type") == "write"),
            )
        ),
        "ftp_commands_count": float(ftp_commands_count),
    }


def session_feature_vector(session: dict[str, Any], feature_names: tuple[str, ...] = FEATURE_NAMES) -> list[float]:
    """Return an ordered feature vector matching feature_names."""
    feats = extract_session_feature_dict(session)
    return [float(feats.get(name, 0.0)) for name in feature_names]
