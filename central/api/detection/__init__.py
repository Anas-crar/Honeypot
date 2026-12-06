"""TRAPSIG Stage 4 detection package: sessions, YAML rules engine, and combiner."""

from .combine import SEVERITY_ORDER, engine_status_summary, evaluate_all_sessions, evaluate_session_detections
from .rules_engine import DetectionRule, evaluate_session_rules, load_rules
from .sessions import cluster_sessions, parse_iso_ts

__all__ = [
    "DetectionRule",
    "SEVERITY_ORDER",
    "cluster_sessions",
    "engine_status_summary",
    "evaluate_all_sessions",
    "evaluate_session_detections",
    "evaluate_session_rules",
    "load_rules",
    "parse_iso_ts",
]
