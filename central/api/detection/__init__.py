"""TRAPSIG detection package: sessions, YAML rules, ML classifier, Isolation Forest, and combiner."""

from .anomaly import (
    ANOMALY_MODEL_FILENAME,
    load_anomaly_model,
    save_anomaly_model,
    score_session_anomaly,
    train_anomaly_detector,
)
from .combine import (
    SEVERITY_ORDER,
    engine_status_summary,
    evaluate_all_sessions,
    evaluate_session_detections,
    load_detection_bundles,
    load_evaluation_report,
)
from .features import FEATURE_LABELS, FEATURE_NAMES, STAGE_CLASSES, extract_session_feature_dict, session_feature_vector
from .ml import (
    ML_MODEL_FILENAME,
    load_ml_model,
    predict_session_ml,
    save_ml_model,
    train_ml_classifier,
)
from .rules_engine import DetectionRule, evaluate_session_rules, load_rules
from .sessions import cluster_sessions, parse_iso_ts

__all__ = [
    "ANOMALY_MODEL_FILENAME",
    "DetectionRule",
    "FEATURE_LABELS",
    "FEATURE_NAMES",
    "ML_MODEL_FILENAME",
    "SEVERITY_ORDER",
    "STAGE_CLASSES",
    "cluster_sessions",
    "engine_status_summary",
    "evaluate_all_sessions",
    "evaluate_session_detections",
    "evaluate_session_rules",
    "extract_session_feature_dict",
    "load_anomaly_model",
    "load_detection_bundles",
    "load_evaluation_report",
    "load_ml_model",
    "load_rules",
    "parse_iso_ts",
    "predict_session_ml",
    "save_anomaly_model",
    "save_ml_model",
    "score_session_anomaly",
    "session_feature_vector",
    "train_anomaly_detector",
    "train_ml_classifier",
]
