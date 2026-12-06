"""Session clustering across all TRAPSIG honeypot devices by source IP."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any


def parse_iso_ts(value: Any) -> float:
    """Parse an ISO-8601 UTC timestamp into epoch seconds; fallback to 0.0."""
    if not isinstance(value, str) or not value.strip():
        return 0.0
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _format_iso(epoch_s: float) -> str:
    return datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _session_id(src_ip: str, first_time: str, first_event_id: str) -> str:
    raw = f"{src_ip}|{first_time}|{first_event_id}".encode("utf-8")
    return "sess-" + hashlib.sha256(raw).hexdigest()[:16]


def _build_features(events: list[dict[str, Any]]) -> dict[str, int]:
    ports = {ev.get("dst_port") for ev in events if ev.get("dst_port") is not None}
    devices = {ev.get("device_id") for ev in events if ev.get("device_id")}
    protocols = {ev.get("protocol") for ev in events if ev.get("protocol")}
    return {
        "total_events": len(events),
        "distinct_ports": len(ports),
        "distinct_devices": len(devices),
        "distinct_protocols": len(protocols),
        "failed_logins": sum(
            1 for ev in events if ev.get("event_type") == "auth_attempt" and ev.get("outcome") == "failure"
        ),
        "successful_logins": sum(
            1 for ev in events if ev.get("event_type") == "auth_attempt" and ev.get("outcome") == "success"
        ),
        "commands_count": sum(1 for ev in events if ev.get("event_type") == "command"),
        "writes_count": sum(1 for ev in events if ev.get("event_type") == "write"),
        "uploads_count": sum(1 for ev in events if ev.get("event_type") == "upload_attempt"),
        "downloads_count": sum(1 for ev in events if ev.get("event_type") == "download_attempt"),
        "reboots_count": sum(1 for ev in events if ev.get("event_type") == "reboot"),
        "setting_changes_count": sum(1 for ev in events if ev.get("event_type") == "setting_change"),
        "http_requests_count": sum(1 for ev in events if ev.get("event_type") == "http_request"),
        "modbus_reads_count": sum(
            1 for ev in events if ev.get("protocol") == "modbus" and ev.get("event_type") == "read"
        ),
        "modbus_writes_count": sum(
            1 for ev in events if ev.get("protocol") == "modbus" and ev.get("event_type") == "write"
        ),
        "redis_writes_count": sum(
            1 for ev in events if ev.get("protocol") == "redis" and ev.get("event_type") == "write"
        ),
    }


def _finalize_session(
    src_ip: str,
    bucket: list[tuple[float, dict[str, Any]]],
    quiet_seconds: int,
    now_ts: float,
) -> dict[str, Any]:
    bucket.sort(key=lambda item: (item[0], str(item[1].get("event_id", ""))))
    events = [item[1] for item in bucket]
    first_ts = bucket[0][0]
    last_ts = bucket[-1][0]
    first_event = events[0]
    first_time = str(first_event.get("event_time") or _format_iso(first_ts))
    last_time = str(events[-1].get("event_time") or _format_iso(last_ts))
    is_open = (now_ts - last_ts) <= max(1, int(quiet_seconds))

    return {
        "session_id": _session_id(src_ip, first_time, str(first_event.get("event_id", ""))),
        "src_ip": src_ip,
        "status": "open" if is_open else "closed",
        "first_seen": first_time,
        "last_seen": last_time,
        "duration_seconds": round(max(0.0, last_ts - first_ts), 2),
        "event_count": len(events),
        "devices": sorted({str(ev.get("device_id")) for ev in events if ev.get("device_id")}),
        "protocols": sorted({str(ev.get("protocol")) for ev in events if ev.get("protocol")}),
        "sensors": sorted({str(ev.get("sensor_id")) for ev in events if ev.get("sensor_id")}),
        "event_ids": [str(ev.get("event_id", "")) for ev in events if ev.get("event_id")],
        "features": _build_features(events),
        "events": events,
    }


def cluster_sessions(
    events: list[dict[str, Any]],
    quiet_seconds: int = 60,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Group device events into sessions per src_ip split after quiet_seconds gaps."""
    reference_now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    quiet = max(1, int(quiet_seconds))

    by_ip: dict[str, list[tuple[float, dict[str, Any]]]] = defaultdict(list)
    for ev in events:
        src_ip = str(ev.get("src_ip") or "").strip()
        if not src_ip:
            continue
        ts = parse_iso_ts(ev.get("event_time")) or parse_iso_ts(ev.get("received_time"))
        if ts <= 0.0:
            ts = reference_now
        by_ip[src_ip].append((ts, ev))

    sessions: list[dict[str, Any]] = []
    for src_ip, items in by_ip.items():
        items.sort(key=lambda item: (item[0], str(item[1].get("event_id", ""))))
        current_bucket: list[tuple[float, dict[str, Any]]] = []
        prev_ts: float | None = None
        for ts, ev in items:
            if prev_ts is not None and (ts - prev_ts) > quiet:
                sessions.append(_finalize_session(src_ip, current_bucket, quiet, reference_now))
                current_bucket = []
            current_bucket.append((ts, ev))
            prev_ts = ts
        if current_bucket:
            sessions.append(_finalize_session(src_ip, current_bucket, quiet, reference_now))

    sessions.sort(key=lambda sess: parse_iso_ts(sess.get("last_seen")), reverse=True)
    return sessions
