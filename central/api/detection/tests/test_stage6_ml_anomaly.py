"""Tests for Stage 6 ML classifier, Isolation Forest anomaly detector, whole-run split, and fallback."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

API_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = API_DIR.parents[1]
sys.path.insert(0, str(API_DIR))

from detection import (  # noqa: E402
    ANOMALY_MODEL_FILENAME,
    ML_MODEL_FILENAME,
    engine_status_summary,
    evaluate_all_sessions,
    evaluate_session_detections,
    load_rules,
    predict_session_ml,
    train_anomaly_detector,
)
from detection.train import (  # noqa: E402
    build_session_dataset,
    main as train_main,
    passes_promotion_gate,
    split_by_whole_run,
)
from store import InMemoryStore  # noqa: E402


def _ev(offset_s: int, **kwargs: Any) -> dict[str, Any]:
    ts = datetime(2026, 12, 7, 10, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_s)
    doc = {
        "schema_version": "1.0",
        "event_id": f"ev-s6-{offset_s}",
        "event_time": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "sensor_id": "vm-b",
        "device_id": "industrial-plc",
        "device_ip": "10.113.137.238",
        "src_ip": "10.113.137.77",
        "dst_port": 502,
        "transport": "tcp",
        "protocol": "modbus",
        "event_type": "read",
        "outcome": "success",
    }
    doc.update(kwargs)
    return doc


def test_whole_run_split_has_zero_run_leakage() -> None:
    # Each run produces two separate sessions (> 60s gap); split must keep both sessions of a run together.
    runs = []
    for idx in range(8):
        lbl = "benign" if idx < 4 else "recon"
        rid = f"run-multi-{idx}"
        runs.append(
            {
                "run_id": rid,
                "label": lbl,
                "src_ip": f"10.113.137.{20 + idx}",
                "events": [
                    _ev(0, event_id=f"{rid}-a", protocol="http", dst_port=80, event_type="http_request", path="/"),
                    _ev(180, event_id=f"{rid}-b", protocol="http", dst_port=80, event_type="http_request", path="/health"),
                ],
            }
        )
    sessions, labels, run_ids = build_session_dataset(runs, quiet_seconds=60)
    assert len(sessions) == 16
    split = split_by_whole_run(sessions, labels, run_ids, test_size=0.25, random_state=42)
    assert set(split["train_runs"]).isdisjoint(set(split["test_runs"]))
    assert len(split["train_sessions"]) + len(split["test_sessions"]) == 16


def test_one_command_training_pipeline_reports_and_promotes(tmp_path: Path) -> None:
    models_dir = tmp_path / "models"
    report_md = tmp_path / "MODEL_REPORT.md"

    rc = train_main(
        [
            "--models-dir",
            str(models_dir),
            "--report-md",
            str(report_md),
            "--runs-per-class",
            "10",
            "--seed",
            "42",
        ]
    )
    assert rc == 0
    assert (models_dir / ML_MODEL_FILENAME).is_file()
    assert (models_dir / ANOMALY_MODEL_FILENAME).is_file()
    assert (models_dir / "evaluation_report.json").is_file()
    assert report_md.is_file()

    report = json.loads((models_dir / "evaluation_report.json").read_text(encoding="utf-8"))
    assert report["training_label"] == "trained and tested on lab-generated data"
    assert report["data_counts"]["zero_run_leakage"] is True
    assert report["promotion"]["promoted"] is True
    assert "per_class" in report["metrics"]
    for cls in ("benign", "recon", "credentials", "intrusion", "manipulation"):
        assert cls in report["metrics"]["per_class"]

    md_text = report_md.read_text(encoding="utf-8")
    assert "trained and tested on lab-generated data" in md_text
    assert "Whole-run split verified" in md_text


def test_model_promotion_gate_rejects_inferior_candidate() -> None:
    active = {"macro_f1": 0.95, "ml_benign_fpr": 0.0, "anomaly_benign_fpr": 0.02}
    worse_f1 = {"macro_f1": 0.80, "ml_benign_fpr": 0.0, "anomaly_benign_fpr": 0.02}
    ok, reason = passes_promotion_gate(worse_f1, active)
    assert ok is False
    assert "regressed" in reason

    higher_fpr = {"macro_f1": 0.96, "ml_benign_fpr": 0.08, "anomaly_benign_fpr": 0.02}
    ok2, reason2 = passes_promotion_gate(higher_fpr, active)
    assert ok2 is False
    assert "false-positive" in reason2 or "FPR" in reason2

    better = {"macro_f1": 0.96, "ml_benign_fpr": 0.0, "anomaly_benign_fpr": 0.02}
    ok3, _ = passes_promotion_gate(better, active)
    assert ok3 is True


def test_ml_prediction_returns_top_features_and_rules_fallback_when_models_removed(tmp_path: Path) -> None:
    models_dir = tmp_path / "models"
    assert (
        train_main(
            [
                "--models-dir",
                str(models_dir),
                "--report-md",
                str(tmp_path / "MODEL_REPORT.md"),
                "--runs-per-class",
                "16",
                "--seed",
                "7",
            ]
        )
        == 0
    )

    status_ready = engine_status_summary(models_dir)
    assert status_ready["ml"]["ready"] is True
    assert status_ready["anomaly"]["ready"] is True
    assert "lab-generated data" in status_ready["ml"]["label"]

    rules = load_rules()
    attack_events = [
        _ev(0, event_id="ev-m1", event_type="read", command="fc3 addr=0 count=5"),
        _ev(1, event_id="ev-m2", event_type="write", command="fc6 addr=1 val=950"),
        _ev(2, event_id="ev-m3", event_type="write", command="fc5 addr=0 val=0"),
    ]
    now_ts = datetime(2026, 12, 7, 10, 0, 5, tzinfo=timezone.utc).timestamp()

    summaries, detections = evaluate_all_sessions(
        attack_events,
        rules,
        quiet_seconds=60,
        now_ts=now_ts,
        models_dir=models_dir,
    )
    assert len(summaries) == 1
    assert "rules" in summaries[0]["engines_agreed"]
    assert "ml" in summaries[0]["engines_agreed"]
    assert summaries[0]["ml_prediction"]["predicted_stage"] == "manipulation"
    assert len(summaries[0]["ml_prediction"]["top_features"]) >= 1
    assert any(d["rule_id"] == "R17_modbus_setpoint_tampering" and "ev-m2" in d["event_ids"] for d in detections)

    # Removing model files must cleanly revert ML/Anomaly to not_ready while YAML rules still detect.
    (models_dir / ML_MODEL_FILENAME).unlink()
    (models_dir / ANOMALY_MODEL_FILENAME).unlink()

    status_fallback = engine_status_summary(models_dir)
    assert status_fallback["rules"]["ready"] is True
    assert status_fallback["ml"]["ready"] is False
    assert status_fallback["ml"]["status"] == "not_ready"
    assert status_fallback["anomaly"]["ready"] is False

    fb_summaries, fb_detections = evaluate_all_sessions(
        attack_events,
        rules,
        quiet_seconds=60,
        now_ts=now_ts,
        models_dir=models_dir,
    )
    assert fb_summaries[0]["engines_agreed"] == ["rules"]
    assert any(d["rule_id"] == "R17_modbus_setpoint_tampering" for d in fb_detections)


def test_isolation_forest_alone_creates_only_low_severity_unusual_behaviour() -> None:
    # Train Isolation Forest strictly on small benign HTTP visits.
    benign_sessions = []
    for i in range(12):
        benign_sessions.append(
            {
                "session_id": f"b-{i}",
                "src_ip": "10.113.137.10",
                "duration_seconds": 2.0 + (i % 3),
                "event_count": 3,
                "devices": ["ip-camera"],
                "protocols": ["http"],
                "features": {"total_events": 3, "distinct_ports": 1, "distinct_devices": 1, "distinct_protocols": 1, "http_requests_count": 3},
                "events": [
                    _ev(0, device_id="ip-camera", protocol="http", dst_port=80, event_type="http_request", path="/"),
                    _ev(1, device_id="ip-camera", protocol="http", dst_port=80, event_type="http_request", path="/styles.css"),
                    _ev(2, device_id="ip-camera", protocol="http", dst_port=80, event_type="http_request", path="/health"),
                ],
            }
        )
    anom_bundle = train_anomaly_detector(benign_sessions, random_state=42)

    # Unusual high-volume benign-path burst (no YAML rule triggers, no ML attack).
    odd_events = [
        _ev(
            i,
            event_id=f"odd-{i}",
            device_id="ip-camera",
            protocol="http",
            dst_port=80,
            event_type="http_request",
            path=f"/asset-{i}.png",
        )
        for i in range(35)
    ]
    odd_session = {
        "session_id": "sess-odd",
        "src_ip": "10.113.137.88",
        "status": "open",
        "first_seen": odd_events[0]["event_time"],
        "last_seen": odd_events[-1]["event_time"],
        "duration_seconds": 34.0,
        "event_count": 35,
        "devices": ["ip-camera"],
        "protocols": ["http"],
        "sensors": ["pi"],
        "event_ids": [e["event_id"] for e in odd_events],
        "events": odd_events,
    }
    summary, hits = evaluate_session_detections(
        odd_session,
        load_rules(),
        ml_bundle=None,
        anomaly_bundle=anom_bundle,
    )
    assert len(hits) == 1
    assert hits[0]["rule_name"] == "Unusual behaviour"
    assert hits[0]["severity"] == "low"
    assert hits[0]["stage"] == "unusual"
    assert hits[0]["engines"] == ["anomaly"]
    assert summary["highest_severity"] == "low"
    assert summary["engines_agreed"] == ["anomaly"]


def test_stage5_adaptation_ignores_low_severity_anomaly_only_session(tmp_path: Path) -> None:
    models_dir = tmp_path / "models"
    assert (
        train_main(
            [
                "--models-dir",
                str(models_dir),
                "--report-md",
                str(tmp_path / "MODEL_REPORT.md"),
                "--runs-per-class",
                "10",
                "--seed",
                "42",
            ]
        )
        == 0
    )
    store = InMemoryStore(devices_dir=REPO_ROOT / "devices", models_dir=models_dir)
    c = store.create_join_code("pi")["code"]
    assert store.consume_join_code(c) == "pi"
    store.register_sensor("pi", "tok-pi", "arm64", "10.113.137.120")
    store.update_heartbeat(
        "pi",
        {
            "lab_ip": "10.113.137.120",
            "arch": "arm64",
            "memory_total_mb": 3795,
            "memory_used_mb": 350,
            "running_device": "ip-camera",
            "device_status": "running",
        },
    )
    # Normal benign visit must not trigger adaptation even with Stage 6 models loaded.
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    store.ingest_event_batch(
        "pi",
        [
            {
                "schema_version": "1.0",
                "event_id": "ev-benign-1",
                "event_time": now_iso,
                "sensor_id": "pi",
                "device_id": "ip-camera",
                "src_ip": "10.113.137.66",
                "dst_port": 80,
                "protocol": "http",
                "event_type": "http_request",
                "outcome": "success",
                "path": "/",
            },
            {
                "schema_version": "1.0",
                "event_id": "ev-benign-2",
                "event_time": now_iso,
                "sensor_id": "pi",
                "device_id": "ip-camera",
                "src_ip": "10.113.137.66",
                "dst_port": 80,
                "protocol": "http",
                "event_type": "http_request",
                "outcome": "success",
                "path": "/styles.css",
            },
        ],
    )
    decisions = store.evaluate_adaptations()
    assert decisions == []
