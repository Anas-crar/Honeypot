"""Isolation Forest anomaly detector trained strictly on benign sessions."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ..features import FEATURE_LABELS, FEATURE_NAMES, session_feature_vector

ANOMALY_MODEL_FILENAME = "anomaly_detector.joblib"
TRAINING_LABEL = "trained and tested on lab-generated data"


def train_anomaly_detector(
    benign_sessions: list[dict[str, Any]],
    *,
    model_version: str | None = None,
    contamination: float | str = 0.01,
    random_state: int = 42,
) -> dict[str, Any]:
    """Fit StandardScaler + IsolationForest exclusively on benign sessions."""
    if len(benign_sessions) < 3:
        raise ValueError("Anomaly detector requires at least 3 benign sessions")

    X = np.asarray([session_feature_vector(s, FEATURE_NAMES) for s in benign_sessions], dtype=float)
    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=50,
                    contamination=contamination,
                    random_state=random_state,
                ),
            ),
        ]
    )
    pipeline.fit(X)

    # Record benign [min, max] envelope so constant-in-benign features (skipped by IF trees) are checked honestly.
    benign_min = X.min(axis=0).tolist()
    benign_max = X.max(axis=0).tolist()
    benign_std = X.std(axis=0).tolist()

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ver = model_version or datetime.now(timezone.utc).strftime("anom-%Y%m%d-%H%M%S")
    return {
        "schema_version": "1.0",
        "model_type": "isolation_forest",
        "model_version": ver,
        "trained_at": now_iso,
        "training_label": TRAINING_LABEL,
        "benign_count": len(benign_sessions),
        "feature_names": list(FEATURE_NAMES),
        "benign_min": benign_min,
        "benign_max": benign_max,
        "benign_std": benign_std,
        "pipeline": pipeline,
    }


def save_anomaly_model(bundle: dict[str, Any], models_dir: Path) -> Path:
    models_dir.mkdir(parents=True, exist_ok=True)
    out_path = models_dir / ANOMALY_MODEL_FILENAME
    joblib.dump(bundle, out_path)
    return out_path


def load_anomaly_model(models_dir: Path) -> dict[str, Any] | None:
    path = models_dir / ANOMALY_MODEL_FILENAME
    if not path.is_file():
        return None
    try:
        bundle = joblib.load(path)
    except Exception:
        return None
    if not isinstance(bundle, dict) or "pipeline" not in bundle or "feature_names" not in bundle:
        return None
    return bundle


def score_sessions_anomaly_batch(
    sessions: list[dict[str, Any]],
    bundle: dict[str, Any] | None,
    *,
    top_k: int = 3,
) -> list[dict[str, Any] | None]:
    """Score multiple sessions in a single vectorized Isolation Forest pass."""
    if bundle is None or not sessions:
        return [None for _ in sessions]

    feature_names = tuple(bundle["feature_names"])
    vecs = [session_feature_vector(s, feature_names) for s in sessions]
    X = np.asarray(vecs, dtype=float)
    pipeline: Pipeline = bundle["pipeline"]
    scaler: StandardScaler = pipeline.named_steps["scaler"]

    preds = pipeline.predict(X)
    raw_decisions = pipeline.decision_function(X)
    z_matrix = scaler.transform(X)

    benign_max = bundle.get("benign_max") or []
    benign_std = bundle.get("benign_std") or []
    model_version = str(bundle.get("model_version", "unknown"))
    training_label = str(bundle.get("training_label", TRAINING_LABEL))

    results: list[dict[str, Any] | None] = []
    for row_idx, vec in enumerate(vecs):
        pred = int(preds[row_idx])
        raw_decision = float(raw_decisions[row_idx])
        envelope_breach = 0.0
        for idx, val in enumerate(vec):
            if idx < len(benign_std) and idx < len(benign_max) and float(benign_std[idx]) == 0.0:
                excess = float(val) - float(benign_max[idx])
                if excess >= 1.0:
                    envelope_breach = max(envelope_breach, excess)

        is_anomaly = (pred == -1) or (envelope_breach >= 1.0)
        anomaly_score = max(-raw_decision, 0.15 * envelope_breach) if is_anomaly else -raw_decision

        z_scores = z_matrix[row_idx]
        deviations: list[dict[str, Any]] = []
        for idx, fname in enumerate(feature_names):
            raw_val = float(vec[idx])
            z_val = float(z_scores[idx])
            if raw_val <= 0.0 and z_val <= 0.5:
                continue
            deviations.append(
                {
                    "feature": fname,
                    "label": FEATURE_LABELS.get(fname, fname),
                    "value": round(raw_val, 3),
                    "z_score": round(z_val, 3),
                }
            )
        ranked = sorted(deviations, key=lambda d: abs(d["z_score"]), reverse=True)[:top_k]
        results.append(
            {
                "is_anomaly": is_anomaly,
                "anomaly_score": round(float(anomaly_score), 4),
                "raw_decision": round(raw_decision, 4),
                "top_features": ranked,
                "model_version": model_version,
                "training_label": training_label,
            }
        )
    return results


def score_session_anomaly(
    session: dict[str, Any],
    bundle: dict[str, Any] | None,
    *,
    top_k: int = 3,
) -> dict[str, Any] | None:
    """Evaluate one session with Isolation Forest and highlight unusual features."""
    return score_sessions_anomaly_batch([session], bundle, top_k=top_k)[0]
