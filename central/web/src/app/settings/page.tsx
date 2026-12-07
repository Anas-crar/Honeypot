"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { EngineStatusMap } from "@/lib/types";

interface SimulatorPack {
  central_lab_ip: string;
  central_url: string;
  tls_fingerprint: string;
  token: string;
  generated_at: string;
  targets: { sensor_id: string; device_id: string; lab_ip: string }[];
}

export default function SettingsPage() {
  const [health, setHealth] = useState<{ status: string; central_lab_ip: string; host_only_ip: string } | null>(null);
  const [engines, setEngines] = useState<EngineStatusMap | null>(null);
  const [ruleCount, setRuleCount] = useState<number>(0);
  const [quietSeconds, setQuietSeconds] = useState<number>(60);
  const [demoMode, setDemoMode] = useState<boolean>(false);
  const [outcomeWindow, setOutcomeWindow] = useState<number>(300);
  const [pack, setPack] = useState<SimulatorPack | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState<boolean>(false);

  async function loadAll() {
    try {
      const [hRes, dRes, aRes] = await Promise.all([
        fetch("/health", { cache: "no-store" }),
        fetch("/api/detection/status", { cache: "no-store" }),
        fetch("/api/adaptation", { cache: "no-store" }),
      ]);
      if (hRes.ok) setHealth(await hRes.json());
      if (dRes.ok) {
        const d = await dRes.json();
        setEngines(d.engines || null);
        setRuleCount(d.rule_count || 0);
        if (d.config?.session_quiet_seconds) {
          setQuietSeconds(d.config.session_quiet_seconds);
        }
      }
      if (aRes.ok) {
        const a = await aRes.json();
        setDemoMode(Boolean(a.demo_mode));
        setOutcomeWindow(Number(a.outcome_window_seconds || 300));
      }
    } catch {
      setError("Failed to contact Central API.");
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  async function generatePack() {
    setError(null);
    setNotice(null);
    const res = await fetch("/api/simulator/pack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    if (!res.ok) {
      setError("Failed to generate simulator pack.");
      return;
    }
    const data: SimulatorPack = await res.json();
    setPack(data);
    setNotice(`Generated lab.json with ${data.targets.length} target(s).`);
  }

  function downloadPack() {
    if (!pack) return;
    const blob = new Blob([JSON.stringify(pack, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "lab.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function saveConfig() {
    setError(null);
    setNotice(null);
    const res = await fetch("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_quiet_seconds: Number(quietSeconds) }),
    });
    if (!res.ok) {
      setError("Session quiet period must be between 10 and 3600 seconds.");
      return;
    }
    const updated = await res.json();
    setQuietSeconds(updated.session_quiet_seconds);
    setNotice(`Saved session quiet period: ${updated.session_quiet_seconds}s.`);
  }

  async function clearData() {
    if (!confirmClear) {
      setConfirmClear(true);
      return;
    }
    setConfirmClear(false);
    setError(null);
    const res = await fetch("/api/data/clear", { method: "POST" });
    if (!res.ok) {
      setError("Failed to clear telemetry data.");
      return;
    }
    setNotice("Cleared events, dead letters, and detections. Joined sensors remain configured.");
  }

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Settings</p>
          <h2>System Settings &amp; Simulator Pack</h2>
          <p className="lede">Lab network details, simulator credentials export, and detection engine settings.</p>
        </div>
      </div>

      {error && <div className="error">{error}</div>}
      {notice && (
        <div className="card" style={{ borderColor: "#337f77" }}>
          <div className="card-body" style={{ color: "#a9eee0" }}>{notice}</div>
        </div>
      )}

      <div className="card">
        <header><h3>Network Addresses</h3></header>
        <div className="card-body">
          {health ? (
            <dl>
              <dt>Status</dt><dd>{health.status}</dd>
              <dt>Host-Only IP</dt><dd>{health.host_only_ip}</dd>
              <dt>Lab IP</dt><dd>{health.central_lab_ip}</dd>
            </dl>
          ) : (
            <div className="empty-state">Waiting for Central API health check...</div>
          )}
        </div>
      </div>

      <div className="card">
        <header>
          <h3>Attack Simulator Pack (lab.json)</h3>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" onClick={generatePack}>Generate Simulator Pack</button>
            {pack && <button type="button" onClick={downloadPack}>Download lab.json</button>}
          </div>
        </header>
        <div className="card-body">
          <p className="muted" style={{ marginBottom: 10 }}>
            Exports current running targets, Central TLS fingerprint, and a simulator token. Copy <code>lab.json</code> to
            the attacker computer and run <code>python trapsig_sim.py preflight</code>.
          </p>
          {pack ? (
            <div>
              <dl style={{ marginBottom: 10 }}>
                <dt>Central URL</dt><dd>{pack.central_url}</dd>
                <dt>Targets</dt><dd>{pack.targets.length} active sensor target(s)</dd>
                <dt>Generated</dt><dd>{pack.generated_at}</dd>
              </dl>
              <div className="code-box">
                {`python simulator/trapsig_sim.py --lab lab.json targets\npython simulator/trapsig_sim.py --lab lab.json preflight\npython simulator/trapsig_sim.py --lab lab.json run recon`}
              </div>
            </div>
          ) : (
            <div className="empty-state">Click &ldquo;Generate Simulator Pack&rdquo; to mint a token and download lab.json.</div>
          )}
        </div>
      </div>

      <div className="card">
        <header><h3>Detection Engines &amp; Models</h3></header>
        <div className="card-body">
          {engines ? (
            <div className="status-pills" style={{ marginBottom: 12 }}>
              <span className="badge ok">Rules: Active ({ruleCount} YAML rules)</span>
              <span className={`badge ${engines.ml?.ready ? "ok" : "warn"}`}>
                {engines.ml?.ready
                  ? `ML Classifier: Active (${engines.ml.model_version || "v1"})`
                  : "ML Classifier: Not ready"}
              </span>
              <span className={`badge ${engines.anomaly?.ready ? "ok" : "warn"}`}>
                {engines.anomaly?.ready
                  ? `Anomaly Detector: Active (${engines.anomaly.model_version || "v1"})`
                  : "Anomaly Detector: Not ready"}
              </span>
              {(engines.ml?.ready || engines.anomaly?.ready) && (
                <span className="badge neutral">Trained &amp; tested on lab-generated data</span>
              )}
            </div>
          ) : (
            <div className="muted" style={{ marginBottom: 12 }}>Loading engine status...</div>
          )}

          {engines?.evaluation && (engines.ml?.ready || engines.anomaly?.ready) ? (
            <div style={{ marginBottom: 14 }}>
              <dl style={{ marginBottom: 10 }}>
                <dt>Training Notice</dt><dd>{engines.evaluation.training_label} ({engines.evaluation.data_source})</dd>
                <dt>Model Versions</dt><dd>{engines.evaluation.ml_model_version} / {engines.evaluation.anomaly_model_version}</dd>
                <dt>Data Split</dt>
                <dd>
                  {engines.evaluation.data_counts.total_runs} runs ({engines.evaluation.data_counts.train_runs} train /{" "}
                  {engines.evaluation.data_counts.test_runs} test, split by whole run) &middot;{" "}
                  {engines.evaluation.data_counts.total_events} events
                </dd>
                <dt>Overall Score</dt>
                <dd>
                  Macro F1: {engines.evaluation.metrics.macro_f1.toFixed(3)} &middot; Accuracy:{" "}
                  {engines.evaluation.metrics.accuracy.toFixed(3)} &middot; ML Benign FP:{" "}
                  {engines.evaluation.metrics.ml_false_positives_on_benign}/{engines.evaluation.metrics.benign_test_count} &middot;{" "}
                  Anomaly Benign FP: {engines.evaluation.metrics.anomaly_false_positives_on_benign}/
                  {engines.evaluation.metrics.benign_test_count}
                </dd>
                <dt>Promotion Gate</dt><dd>{engines.evaluation.promotion.reason}</dd>
              </dl>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Class</th>
                      <th>Precision</th>
                      <th>Recall</th>
                      <th>F1</th>
                      <th>Support</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(engines.evaluation.metrics.per_class).map(([cls, row]) => (
                      <tr key={cls}>
                        <td><strong>{cls}</strong></td>
                        <td>{row.precision.toFixed(3)}</td>
                        <td>{row.recall.toFixed(3)}</td>
                        <td>{row.f1.toFixed(3)}</td>
                        <td>{row.support}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : (
            <div className="muted" style={{ marginBottom: 12 }}>
              ML and anomaly models are not loaded. YAML rules continue running normally.
            </div>
          )}

          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <label htmlFor="quiet-sec" className="muted">Session quiet period (seconds):</label>
            <input
              id="quiet-sec"
              type="number"
              min={10}
              max={3600}
              value={quietSeconds}
              onChange={(e) => setQuietSeconds(Number(e.target.value))}
              style={{ width: 90 }}
            />
            <button type="button" onClick={saveConfig}>Save Quiet Period</button>
          </div>
        </div>
      </div>

      <div className="card">
        <header>
          <h3>Adaptive Defence Mode &amp; Reset</h3>
          <Link href="/adaptive-defence">Open Adaptive Defence</Link>
        </header>
        <div className="card-body" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <div>
            <span className={`badge ${demoMode ? "warn" : "ok"}`} style={{ marginRight: 8 }}>
              {demoMode ? `DEMO MODE ON (${outcomeWindow}s window)` : `NORMAL MODE (${outcomeWindow}s window)`}
            </span>
            <span className="muted">Demo Mode disables exploration and shortens evaluation to 60 s.</span>
          </div>
          <button
            type="button"
            onClick={async () => {
              const r = await fetch("/api/adaptation/config", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ demo_mode: !demoMode }),
              });
              if (r.ok) {
                const u = await r.json();
                setDemoMode(Boolean(u.demo_mode));
                setOutcomeWindow(Number(u.outcome_window_seconds || 300));
              }
            }}
          >
            {demoMode ? "Disable Demo Mode" : "Enable Demo Mode"}
          </button>
        </div>
      </div>

      <div className="card">
        <header><h3>Telemetry Maintenance</h3></header>
        <div className="card-body" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <span className="muted">Clear captured honeypot events, dead letters, and rule detections while keeping sensors joined.</span>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" className={confirmClear ? "danger" : "warn"} onClick={clearData}>
              {confirmClear ? "Confirm Clear All Telemetry" : "Clear Events & Detections"}
            </button>
            {confirmClear && (
              <button type="button" onClick={() => setConfirmClear(false)}>Cancel</button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
