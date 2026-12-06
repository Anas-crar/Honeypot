"""Declarative YAML detection rules engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

RULES_DIR = Path(__file__).resolve().parent / "rules"

VALID_SEVERITIES = ("low", "medium", "high", "critical")
VALID_STAGES = ("recon", "credentials", "intrusion", "manipulation")


@dataclass(frozen=True)
class DetectionRule:
    """A single declarative YAML detection rule."""

    id: str
    name: str
    description: str
    severity: str
    stage: str
    mitre_id: str
    mitre_name: str
    mitre_tactic: str
    match: dict[str, Any]
    source_file: str


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value]
    return [str(value)]


def load_rules(rules_dir: Path | None = None) -> list[DetectionRule]:
    """Load and validate all YAML rule files sorted by rule id."""
    folder = rules_dir or RULES_DIR
    rules: list[DetectionRule] = []
    seen_ids: set[str] = set()
    for path in sorted(folder.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        rule_id = str(raw["id"]).strip()
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate detection rule id: {rule_id}")
        seen_ids.add(rule_id)
        severity = str(raw["severity"]).strip().lower()
        stage = str(raw["stage"]).strip().lower()
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{severity}' in {path.name}")
        if stage not in VALID_STAGES:
            raise ValueError(f"Invalid stage '{stage}' in {path.name}")
        rules.append(
            DetectionRule(
                id=rule_id,
                name=str(raw["name"]).strip(),
                description=str(raw["description"]).strip(),
                severity=severity,
                stage=stage,
                mitre_id=str(raw["mitre_id"]).strip(),
                mitre_name=str(raw["mitre_name"]).strip(),
                mitre_tactic=str(raw["mitre_tactic"]).strip(),
                match=dict(raw.get("match") or {}),
                source_file=path.name,
            )
        )
    return sorted(rules, key=lambda r: r.id)


def _event_matches(event: dict[str, Any], flt: dict[str, Any]) -> bool:
    if "protocol" in flt:
        if str(event.get("protocol", "")).lower() not in {p.lower() for p in _as_list(flt["protocol"])}:
            return False
    if "event_type" in flt:
        if str(event.get("event_type", "")).lower() not in {e.lower() for e in _as_list(flt["event_type"])}:
            return False
    if "outcome" in flt:
        if str(event.get("outcome", "")).lower() not in {o.lower() for o in _as_list(flt["outcome"])}:
            return False
    if "device_id" in flt:
        if str(event.get("device_id", "")).lower() not in {d.lower() for d in _as_list(flt["device_id"])}:
            return False
    if "method" in flt:
        if str(event.get("method", "")).upper() not in {m.upper() for m in _as_list(flt["method"])}:
            return False
    if "username_in" in flt:
        user = str(event.get("username", "")).strip().lower()
        if not user or user not in {u.lower() for u in _as_list(flt["username_in"])}:
            return False
    if flt.get("has_username") and not str(event.get("username", "")).strip():
        return False
    if "path_contains" in flt:
        path_val = str(event.get("path", "")).lower()
        needles = [n.lower() for n in _as_list(flt["path_contains"])]
        if not path_val or not any(needle in path_val for needle in needles):
            return False
    if "command_regex" in flt:
        cmd_val = str(event.get("command", ""))
        if not cmd_val or not re.search(str(flt["command_regex"]), cmd_val):
            return False
    return True


def _check_clause(events: list[dict[str, Any]], clause: dict[str, Any]) -> list[dict[str, Any]] | None:
    flt = dict(clause.get("filter") or {})
    matched = [ev for ev in events if _event_matches(ev, flt)]

    min_events = int(clause.get("min_events", 1))
    if len(matched) < min_events:
        return None

    if "min_distinct_ports" in clause:
        ports = {ev.get("dst_port") for ev in matched if ev.get("dst_port") is not None}
        if len(ports) < int(clause["min_distinct_ports"]):
            return None

    if "min_distinct_paths" in clause:
        paths = {str(ev.get("path")) for ev in matched if ev.get("path")}
        if len(paths) < int(clause["min_distinct_paths"]):
            return None

    if "min_distinct_devices" in clause:
        devices = {str(ev.get("device_id")) for ev in matched if ev.get("device_id")}
        if len(devices) < int(clause["min_distinct_devices"]):
            return None

    if "min_distinct_protocols" in clause:
        protocols = {str(ev.get("protocol")) for ev in matched if ev.get("protocol")}
        if len(protocols) < int(clause["min_distinct_protocols"]):
            return None

    if "min_distinct_usernames" in clause:
        users = {str(ev.get("username")).lower() for ev in matched if ev.get("username")}
        if len(users) < int(clause["min_distinct_usernames"]):
            return None

    return matched


def evaluate_rule(session: dict[str, Any], rule: DetectionRule) -> dict[str, Any] | None:
    """Evaluate one rule against a session; return detection dict or None."""
    events: list[dict[str, Any]] = list(session.get("events") or [])
    if not events:
        return None

    primary = _check_clause(events, rule.match)
    if primary is None:
        return None

    extra_matched: list[dict[str, Any]] = []
    for req in rule.match.get("also_requires") or []:
        sub = _check_clause(events, dict(req))
        if sub is None:
            return None
        extra_matched.extend(sub)

    combined_events = primary + extra_matched
    seen_ids: set[str] = set()
    event_ids: list[str] = []
    devices: set[str] = set()
    protocols: set[str] = set()
    for ev in combined_events:
        eid = str(ev.get("event_id") or "")
        if eid and eid not in seen_ids:
            seen_ids.add(eid)
            event_ids.append(eid)
        if ev.get("device_id"):
            devices.add(str(ev["device_id"]))
        if ev.get("protocol"):
            protocols.add(str(ev["protocol"]))

    reason = (
        f"{rule.description} "
        f"({len(event_ids)} matching event{'s' if len(event_ids) != 1 else ''} "
        f"across {', '.join(sorted(devices)) or 'unknown device'})"
    )
    session_id = str(session["session_id"])
    return {
        "detection_id": f"det-{session_id}-{rule.id}",
        "session_id": session_id,
        "src_ip": str(session["src_ip"]),
        "session_status": str(session.get("status", "open")),
        "rule_id": rule.id,
        "rule_name": rule.name,
        "description": rule.description,
        "severity": rule.severity,
        "stage": rule.stage,
        "mitre_id": rule.mitre_id,
        "mitre_name": rule.mitre_name,
        "mitre_tactic": rule.mitre_tactic,
        "reason": reason,
        "devices": sorted(devices),
        "protocols": sorted(protocols),
        "event_ids": event_ids,
        "matched_event_count": len(event_ids),
        "first_seen": session.get("first_seen"),
        "last_seen": session.get("last_seen"),
        "detected_at": str(combined_events[-1].get("event_time") or session.get("last_seen")),
        "engines": ["rules"],
    }


def evaluate_session_rules(session: dict[str, Any], rules: list[DetectionRule]) -> list[dict[str, Any]]:
    """Evaluate all rules against a single session."""
    hits: list[dict[str, Any]] = []
    for rule in rules:
        det = evaluate_rule(session, rule)
        if det is not None:
            hits.append(det)
    return hits
