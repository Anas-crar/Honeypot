"""Logistic Regression session classifier with per-prediction feature contributions."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ..features import FEATURE_LABELS, FEATURE_NAMES, session_feature_vector

ML_MODEL_FILENAME = "ml_classifier.joblib"
TRAINING_LABEL = "trained and tested on lab-generated data"


def train_ml_classifier(
    sessions: list[dict[str, Any]],
    labels: list[str],
    *,
    model_version: str | None = None,
    random_state: int = 42,
    C: float = 1.0,
) -> dict[str, Any]:
    """Fit StandardScaler + LogisticRegression on session feature vectors."""
    if len(sessions) != len(labels) or not sessions:
        raise ValueError("Training sessions and labels must be non-empty and equal length")
    unique_labels = sorted({str(lbl) for lbl in labels})
    if len(unique_labels) < 2:
        raise ValueError("ML classifier requires at least two distinct session classes")

    X = np.asarray([session_feature_vector(s, FEATURE_NAMES) for s in sessions], dtype=float)
    y = np.asarray([str(lbl) for lbl in labels])

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(C=C, max_iter=1000, random_state=random_state)),
        ]
    )
    pipeline.fit(X, y)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ver = model_version or datetime.now(timezone.utc).strftime("ml-%Y%m%d-%H%M%S")
    return {
        "schema_version": "1.0",
        "model_type": "logistic_regression",
        "model_version": ver,
        "trained_at": now_iso,
        "training_label": TRAINING_LABEL,
        "feature_names": list(FEATURE_NAMES),
        "classes": [str(c) for c in pipeline.named_steps["clf"].classes_],
        "pipeline": pipeline,
    }


def save_ml_model(bundle: dict[str, Any], models_dir: Path) -> Path:
    models_dir.mkdir(parents=True, exist_ok=True)
    out_path = models_dir / ML_MODEL_FILENAME
    joblib.dump(bundle, out_path)
    return out_path


def load_ml_model(models_dir: Path) -> dict[str, Any] | None:
    path = models_dir / ML_MODEL_FILENAME
    if not path.is_file():
        return None
    try:
        bundle = joblib.load(path)
    except Exception:
        return None
    if not isinstance(bundle, dict) or "pipeline" not in bundle or "feature_names" not in bundle:
        return None
    return bundle


def predict_sessions_ml_batch(
    sessions: list[dict[str, Any]],
    bundle: dict[str, Any] | None,
    *,
    top_k: int = 3,
) -> list[dict[str, Any] | None]:
    """Classify multiple sessions in one vectorized LogisticRegression pass."""
    if bundle is None or not sessions:
        return [None for _ in sessions]

    feature_names = tuple(bundle["feature_names"])
    vecs = [session_feature_vector(s, feature_names) for s in sessions]
    X = np.asarray(vecs, dtype=float)
    pipeline: Pipeline = bundle["pipeline"]
    scaler: StandardScaler = pipeline.named_steps["scaler"]
    clf: LogisticRegression = pipeline.named_steps["clf"]

    probs_mat = pipeline.predict_proba(X)
    x_scaled_mat = scaler.transform(X)
    classes = [str(c) for c in clf.classes_]
    model_version = str(bundle.get("model_version", "unknown"))
    training_label = str(bundle.get("training_label", TRAINING_LABEL))

    results: list[dict[str, Any] | None] = []
    for row_idx, vec in enumerate(vecs):
        probs = probs_mat[row_idx]
        best_idx = int(np.argmax(probs))
        pred_class = classes[best_idx]
        confidence = float(probs[best_idx])

        x_scaled = x_scaled_mat[row_idx]
        if len(classes) == 2:
            coef_row = clf.coef_[0] if best_idx == 1 else -clf.coef_[0]
        else:
            coef_row = clf.coef_[best_idx]

        contribs: list[dict[str, Any]] = []
        for idx, fname in enumerate(feature_names):
            contrib = float(coef_row[idx] * x_scaled[idx])
            raw_val = float(vec[idx])
            if raw_val <= 0.0 and contrib <= 0.0:
                continue
            contribs.append(
                {
                    "feature": fname,
                    "label": FEATURE_LABELS.get(fname, fname),
                    "value": round(raw_val, 3),
                    "contribution": round(contrib, 4),
                }
            )

        positive = [c for c in contribs if c["contribution"] > 0.0]
        ranked = sorted(positive or contribs, key=lambda c: abs(c["contribution"]), reverse=True)[:top_k]

        results.append(
            {
                "predicted_stage": pred_class,
                "confidence": round(confidence, 4),
                "probabilities": {cls: round(float(p), 4) for cls, p in zip(classes, probs)},
                "top_features": ranked,
                "model_version": model_version,
                "training_label": training_label,
            }
        )
    return results


def predict_session_ml(
    session: dict[str, Any],
    bundle: dict[str, Any] | None,
    *,
    top_k: int = 3,
) -> dict[str, Any] | None:
    """Classify one session and return predicted stage, confidence, and main features."""
    return predict_sessions_ml_batch([session], bundle, top_k=top_k)[0]
