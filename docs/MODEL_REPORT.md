# TRAPSIG Stage 6/8 Model Evaluation Report

**Label:** trained and tested on lab-generated data
**Generated:** 2026-12-07T09:48:26Z
**Data Source:** `lab_scenario_generator` across all 16 device types (run inside `trapsig-admin-api` on Central VM)
**ML Model Version:** `ml-20261207-094825`
**Anomaly Model Version:** `anom-20261207-094825`

## Dataset & Whole-Run Split
- Total runs: **96** (train: 72, test: 24)
- Total sessions: **96** (train: 72, test: 24)
- Total events: **633**
- Whole-run split verified (zero `run_id` overlap): **True**

## Held-Out Test Metrics (ML Logistic Regression)
- Accuracy: **1.0000** | Macro F1: **1.0000**
- Benign false positives: **0 / 8** (FPR: 0.0000)

| Class | Precision | Recall | F1 | Support |
| --- | --- | --- | --- | --- |
| `benign` | 1.0000 | 1.0000 | 1.0000 | 8 |
| `recon` | 1.0000 | 1.0000 | 1.0000 | 4 |
| `credentials` | 1.0000 | 1.0000 | 1.0000 | 4 |
| `intrusion` | 1.0000 | 1.0000 | 1.0000 | 4 |
| `manipulation` | 1.0000 | 1.0000 | 1.0000 | 4 |

## Held-Out Test Metrics (Isolation Forest Anomaly Detector)
- Trained strictly on benign sessions.
- Benign false positives: **0 / 8** (FPR: 0.0000)
- Attack session anomaly rate: **1.0000** (16 attack test sessions)

## Model Comparison & Promotion Gate
- **Promoted:** `True`
- **Reason:** Promoted: candidate ML macro F1=1.000 (active 0.911), ML benign FPR=0.000 (active 0.000), Anomaly benign FPR=0.000 (active 0.000).
