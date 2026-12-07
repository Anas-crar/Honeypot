"""Combine YAML rules, ML classifier, and Isolation Forest anomaly detector per session."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

from .anomaly import (
    ANOMALY_MODEL_FILENAME,
    load_anomaly_model,
    score_session_anomaly,
    score_sessions_anomaly_batch,
)
from .ml import (
    ML_MODEL_FILENAME,
    load_ml_model,
    predict_session_ml,
    predict_sessions_ml_batch,
)
from .rules_engine import DetectionRule, evaluate_session_rules
from .sessions import cluster_sessions

DEFAULT_MODELS_DIR = Path(os.environ.get("TRAPSIG_MODELS_DIR", "/data/models"))
REPORT_JSON_FILENAME = "evaluation_report.json"
TRAINING_LABEL = "trained and tested on lab-generated data"

SEVERITY_ORDER: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

STAGE_ORDER: dict[str, int] = {
    "benign": 0,
    "unusual": 0,
    "recon": 1,
    "credentials": 2,
    "intrusion": 3,
    "manipulation": 4,
}

STAGE_DEFAULT_SEVERITY: dict[str, str] = {
    "recon": "low",
    "credentials": "medium",
    "intrusion": "high",
    "manipulation": "critical",
}

_CACHE_LOCK = threading.Lock()
_BUNDLE_CACHE: dict[
    str,
    tuple[tuple[tuple[int, int] | None, ...], tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]],
] = {}


def resolve_models_dir(models_dir: Path | None = None) -> Path:
    if models_dir is not None:
        return models_dir
    env_val = os.environ.get("TRAPSIG_MODELS_DIR", "").strip()
    if env_val:
        return Path(env_val)
    return DEFAULT_MODELS_DIR


def _file_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return None


def load_evaluation_report(models_dir: Path | None = None) -> dict[str, Any] | None:
    folder = resolve_models_dir(models_dir)
    path = folder / REPORT_JSON_FILENAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def load_detection_bundles(
    models_dir: Path | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
    """Load ML classifier, Isolation Forest anomaly model, and evaluation report with mtime caching."""
    folder = resolve_models_dir(models_dir)
    sig = (
        _file_sig(folder / ML_MODEL_FILENAME),
        _file_sig(folder / ANOMALY_MODEL_FILENAME),
        _file_sig(folder / REPORT_JSON_FILENAME),
    )
    key = str(folder)
    with _CACHE_LOCK:
        cached = _BUNDLE_CACHE.get(key)
        if cached is not None and cached[0] == sig:
            return cached[1]
        ml_bundle = load_ml_model(folder)
        anomaly_bundle = load_anomaly_model(folder)
        report = load_evaluation_report(folder)
        value = (ml_bundle, anomaly_bundle, report)
        _BUNDLE_CACHE[key] = (sig, value)
        return value


def engine_status_summary(models_dir: Path | None = None) -> dict[str, Any]:
    """Return honest readiness status of the three TRAPSIG detection engines."""
    ml_bundle, anomaly_bundle, report = load_detection_bundles(models_dir)

    ml_ready = ml_bundle is not None
    anom_ready = anomaly_bundle is not None
    ml_version = str(ml_bundle.get("model_version", "")) if ml_bundle else None
    anom_version = str(anomaly_bundle.get("model_version", "")) if anomaly_bundle else None

    return {
        "rules": {
            "ready": True,
            "status": "active",
            "label": "YAML Rules Engine (Active)",
        },
        "ml": {
            "ready": ml_ready,
            "status": "active" if ml_ready else "not_ready",
            "label": (
                f"ML Classifier active ({ml_version}) — {TRAINING_LABEL}"
                if ml_ready
                else "ML Classifier not ready (run Stage 6 trainer)"
            ),
            "model_version": ml_version,
            "trained_at": ml_bundle.get("trained_at") if ml_bundle else None,
            "training_label": TRAINING_LABEL if ml_ready else None,
        },
        "anomaly": {
            "ready": anom_ready,
            "status": "active" if anom_ready else "not_ready",
            "label": (
                f"Anomaly Detector active ({anom_version}) — {TRAINING_LABEL}"
                if anom_ready
                else "Anomaly Detector not ready (run Stage 6 trainer)"
            ),
            "model_version": anom_version,
            "trained_at": anomaly_bundle.get("trained_at") if anomaly_bundle else None,
            "training_label": TRAINING_LABEL if anom_ready else None,
        },
        "evaluation": report,
    }


def _combine_session_with_results(
    session: dict[str, Any],
    rules: list[DetectionRule],
    ml_res: dict[str, Any] | None,
    anom_res: dict[str, Any] | None,
    *,
    ml_confidence_threshold: float = 0.55,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    hits = evaluate_session_rules(session, rules)
    engines_agreed: list[str] = ["rules"] if hits else []

    ml_attack = (
        ml_res is not None
        and ml_res["predicted_stage"] != "benign"
        and float(ml_res["confidence"]) >= ml_confidence_threshold
    )
    if ml_attack and ml_res is not None:
        engines_agreed.append("ml")
        pred_stage = str(ml_res["predicted_stage"])
        matched_stage_rule = False
        for det in hits:
            if det.get("stage") == pred_stage:
                matched_stage_rule = True
                if "ml" not in det["engines"]:
                    det["engines"] = [*det["engines"], "ml"]
                det["ml_confidence"] = ml_res["confidence"]
                det["top_features"] = ml_res["top_features"]
        if not matched_stage_rule:
            feat_text = ", ".join(
                f"{f['label']}={f['value']}" for f in (ml_res.get("top_features") or [])[:3]
            )
            hits.append(
                {
                    "detection_id": f"det-{session['session_id']}-ML-{pred_stage}",
                    "session_id": str(session["session_id"]),
                    "src_ip": str(session["src_ip"]),
                    "session_status": str(session.get("status", "open")),
                    "rule_id": "ML_CLASSIFIER",
                    "rule_name": f"ML Stage Prediction: {pred_stage}",
                    "description": f"Logistic regression classified session as {pred_stage} ({TRAINING_LABEL}).",
                    "severity": STAGE_DEFAULT_SEVERITY.get(pred_stage, "low"),
                    "stage": pred_stage,
                    "mitre_id": "-",
                    "mitre_name": "ML Behaviour Classification",
                    "mitre_tactic": "Supervised ML",
                    "reason": (
                        f"ML classifier predicted {pred_stage} "
                        f"({ml_res['confidence'] * 100:.0f}% confidence; {TRAINING_LABEL})."
                        + (f" Main features: {feat_text}" if feat_text else "")
                    ),
                    "devices": list(session.get("devices") or []),
                    "protocols": list(session.get("protocols") or []),
                    "event_ids": [],
                    "matched_event_count": int(session.get("event_count", 0)),
                    "first_seen": session.get("first_seen"),
                    "last_seen": session.get("last_seen"),
                    "detected_at": str(session.get("last_seen") or ""),
                    "engines": ["ml"],
                    "ml_confidence": ml_res["confidence"],
                    "top_features": ml_res["top_features"],
                }
            )

    if anom_res is not None and anom_res["is_anomaly"]:
        engines_agreed.append("anomaly")
        if hits:
            for det in hits:
                if "anomaly" not in det["engines"]:
                    det["engines"] = [*det["engines"], "anomaly"]
                det["anomaly_score"] = anom_res["anomaly_score"]
        else:
            feat_text = ", ".join(
                f"{f['label']}={f['value']}" for f in (anom_res.get("top_features") or [])[:3]
            )
            hits.append(
                {
                    "detection_id": f"det-{session['session_id']}-ANOMALY",
                    "session_id": str(session["session_id"]),
                    "src_ip": str(session["src_ip"]),
                    "session_status": str(session.get("status", "open")),
                    "rule_id": "ANOMALY_ISOLATION_FOREST",
                    "rule_name": "Unusual behaviour",
                    "description": f"Isolation Forest flagged deviation from benign sessions ({TRAINING_LABEL}).",
                    "severity": "low",
                    "stage": "unusual",
                    "mitre_id": "-",
                    "mitre_name": "Unusual behaviour",
                    "mitre_tactic": "Anomaly Detection",
                    "reason": (
                        f"Anomaly detector flagged unusual behaviour (score {anom_res['anomaly_score']:.3f}; {TRAINING_LABEL})."
                        + (f" Key deviations: {feat_text}" if feat_text else "")
                    ),
                    "devices": list(session.get("devices") or []),
                    "protocols": list(session.get("protocols") or []),
                    "event_ids": [],
                    "matched_event_count": int(session.get("event_count", 0)),
                    "first_seen": session.get("first_seen"),
                    "last_seen": session.get("last_seen"),
                    "detected_at": str(session.get("last_seen") or ""),
                    "engines": ["anomaly"],
                    "anomaly_score": anom_res["anomaly_score"],
                    "top_features": anom_res["top_features"],
                }
            )

    hits.sort(
        key=lambda d: (
            SEVERITY_ORDER.get(str(d.get("severity", "low")), 0),
            STAGE_ORDER.get(str(d.get("stage", "benign")), 0),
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
    summary["engines_agreed"] = engines_agreed
    summary["mitre_ids"] = sorted({str(d["mitre_id"]) for d in hits if d.get("mitre_id") not in (None, "", "-")})
    summary["rule_ids"] = [str(d["rule_id"]) for d in hits]
    summary["detections"] = hits
    summary["ml_prediction"] = ml_res
    summary["anomaly"] = anom_res
    return summary, hits


def evaluate_session_detections(
    session: dict[str, Any],
    rules: list[DetectionRule],
    *,
    ml_bundle: dict[str, Any] | None = None,
    anomaly_bundle: dict[str, Any] | None = None,
    ml_confidence_threshold: float = 0.55,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Evaluate one session across rules, optional ML, and optional Isolation Forest."""
    ml_res = predict_session_ml(session, ml_bundle) if ml_bundle is not None else None
    anom_res = score_session_anomaly(session, anomaly_bundle) if anomaly_bundle is not None else None
    return _combine_session_with_results(
        session,
        rules,
        ml_res,
        anom_res,
        ml_confidence_threshold=ml_confidence_threshold,
    )


def evaluate_all_sessions(
    events: list[dict[str, Any]],
    rules: list[DetectionRule],
    quiet_seconds: int = 60,
    now_ts: float | None = None,
    *,
    models_dir: Path | None = None,
    use_models: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Cluster raw events into sessions and evaluate every open & closed session."""
    raw_sessions = cluster_sessions(events, quiet_seconds=quiet_seconds, now_ts=now_ts)
    ml_bundle: dict[str, Any] | None = None
    anomaly_bundle: dict[str, Any] | None = None
    if use_models:
        ml_bundle, anomaly_bundle, _ = load_detection_bundles(models_dir)

    ml_results = predict_sessions_ml_batch(raw_sessions, ml_bundle) if ml_bundle is not None else [None] * len(raw_sessions)
    anom_results = (
        score_sessions_anomaly_batch(raw_sessions, anomaly_bundle) if anomaly_bundle is not None else [None] * len(raw_sessions)
    )

    summaries: list[dict[str, Any]] = []
    all_detections: list[dict[str, Any]] = []
    for raw_sess, ml_res, anom_res in zip(raw_sessions, ml_results, anom_results):
        summary, hits = _combine_session_with_results(raw_sess, rules, ml_res, anom_res)
        summaries.append(summary)
        all_detections.extend(hits)
    all_detections.sort(key=lambda d: str(d.get("detected_at", "")), reverse=True)
    return summaries, all_detections
