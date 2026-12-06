"""Combine detection engines across sessions (Stage 4: rules active, ML/Anomaly marked not ready)."""

from __future__ import annotations

from typing import Any

from .rules_engine import DetectionRule, evaluate_session_rules
from .sessions import cluster_sessions

SEVERITY_ORDER: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

STAGE_ORDER: dict[str, int] = {
    "recon": 1,
    "credentials": 2,
    "intrusion": 3,
    "manipulation": 4,
}


def engine_status_summary() -> dict[str, Any]:
    """Return honest readiness status of the three TRAPSIG detection engines."""
    return {
        "rules": {
            "ready": True,
            "status": "active",
            "label": "YAML Rules Engine (Active)",
        },
        "ml": {
            "ready": False,
            "status": "not_ready",
            "label": "ML Classifier not ready (added in Stage 6)",
        },
        "anomaly": {
            "ready": False,
            "status": "not_ready",
            "label": "Anomaly Detector not ready (added in Stage 6)",
        },
    }


def evaluate_session_detections(
    session: dict[str, Any],
    rules: list[DetectionRule],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Evaluate one session and return (summary_session, detections)."""
    hits = evaluate_session_rules(session, rules)
    hits.sort(
        key=lambda d: (
            SEVERITY_ORDER.get(str(d.get("severity", "low")), 0),
            STAGE_ORDER.get(str(d.get("stage", "recon")), 0),
            str(d.get("rule_id", "")),
        ),
        reverse=True,
    )

    highest_severity = "none"
    highest_stage = "benign"
    if hits:
        highest_severity = max(
            (str(d["severity"]) for d in hits),
            key=lambda s: SEVERITY_ORDER.get(s, 0),
        )
        highest_stage = max(
            (str(d["stage"]) for d in hits),
            key=lambda st: STAGE_ORDER.get(st, 0),
        )

    summary = {k: v for k, v in session.items() if k != "events"}
    summary["detection_count"] = len(hits)
    summary["highest_severity"] = highest_severity
    summary["attack_stage"] = highest_stage
    summary["engines_agreed"] = ["rules"] if hits else []
    summary["mitre_ids"] = sorted({str(d["mitre_id"]) for d in hits})
    summary["rule_ids"] = [str(d["rule_id"]) for d in hits]
    summary["detections"] = hits
    return summary, hits


def evaluate_all_sessions(
    events: list[dict[str, Any]],
    rules: list[DetectionRule],
    quiet_seconds: int = 60,
    now_ts: float | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Cluster raw events into sessions and evaluate every open & closed session."""
    raw_sessions = cluster_sessions(events, quiet_seconds=quiet_seconds, now_ts=now_ts)
    summaries: list[dict[str, Any]] = []
    all_detections: list[dict[str, Any]] = []
    for raw_sess in raw_sessions:
        summary, hits = evaluate_session_detections(raw_sess, rules)
        summaries.append(summary)
        all_detections.extend(hits)
    all_detections.sort(key=lambda d: str(d.get("detected_at", "")), reverse=True)
    return summaries, all_detections
