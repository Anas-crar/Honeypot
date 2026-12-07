"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { ApiBanner } from "@/components/ApiBanner";
import type { AdaptationOverview } from "@/lib/types";

function statusClass(status: string): string {
  if (status === "confirmed" || status === "effective") return "ok";
  if (status === "unsupported" || status === "attacker_succeeded") return "danger";
  if (status === "pending" || status === "mixed") return "warn";
  return "neutral";
}

export default function AdaptiveDefencePage() {
  const [data, setData] = useState<AdaptationOverview | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/adaptation", { cache: "no-store" });
      if (!res.ok) throw new Error("Failed to load Adaptive Defence status");
      setData(await res.json());
      setReady(true);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach Central API");
    }
  }, []);

  useEffect(() => {
    load();
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [load]);

  async function toggleDemoMode() {
    if (!data) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/adaptation/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ demo_mode: !data.demo_mode }),
      });
      if (!res.ok) throw new Error("Failed to update Demo Mode");
      const updated = await res.json();
      setData(updated);
      setNotice(
        updated.demo_mode
          ? "Demo Mode enabled: exploration off, 60 s outcome window."
          : "Normal Learning Mode enabled: Thompson exploration active, 300 s outcome window.",
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setBusy(false);
    }
  }

  async function resetScores() {
    if (!confirmReset) {
      setConfirmReset(true);
      return;
    }
    setConfirmReset(false);
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/adaptation/reset", { method: "POST" });
      if (!res.ok) throw new Error("Reset failed");
      const updated = await res.json();
      setData(updated);
      setNotice("Live scores reset to baseline simulation priors. Sensors are clearing active actions.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reset failed");
    } finally {
      setBusy(false);
    }
  }

  const decisions = data?.decisions || [];
  const actions = data?.active_actions || [];
  const scores = data?.scores || [];

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Adaptive Defence</p>
          <h2>Contextual Bandit &amp; Active Policies</h2>
          <p className="lede">
            Thompson Sampling selects per-attacker actions; policies are shown as confirmed only after sensor acknowledgement.
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          {data && (
            <span className={`badge ${data.demo_mode ? "warn" : "ok"}`}>
              {data.demo_mode
                ? `DEMO MODE ON (${data.outcome_window_seconds}s window, explore off)`
                : `NORMAL MODE (${data.outcome_window_seconds}s window, explore on)`}
            </span>
          )}
          <button type="button" disabled={busy || !data} onClick={toggleDemoMode}>
            {data?.demo_mode ? "Disable Demo Mode" : "Enable Demo Mode"}
          </button>
          <button type="button" className={confirmReset ? "danger" : "warn"} disabled={busy || !data} onClick={resetScores}>
            {confirmReset ? "Confirm Reset to Starting Scores" : "Reset to Starting Scores"}
          </button>
          {confirmReset && (
            <button type="button" onClick={() => setConfirmReset(false)}>Cancel</button>
          )}
        </div>
      </div>

      <ApiBanner error={error} ready={ready} />
      {notice && (
        <div className="card" style={{ borderColor: "#337f77" }}>
          <div className="card-body" style={{ color: "#a9eee0" }}>{notice}</div>
        </div>
      )}

      {data && data.reset_nonce > 0 && (
        <div className="card">
          <header>
            <h3>Reset Confirmation Status (Reset #{data.reset_nonce})</h3>
            <span className="muted">Last reset: {data.last_reset_at || "-"}</span>
          </header>
          <div className="card-body">
            <div className="status-pills" style={{ marginBottom: 0 }}>
              {data.reset_status.length === 0 ? (
                <span className="muted">No joined sensors yet.</span>
              ) : (
                data.reset_status.map((r) => (
                  <span key={r.sensor_id} className={`badge ${r.confirmed ? "ok" : "warn"}`}>
                    {r.sensor_id}: {r.confirmed ? "reset confirmed" : "waiting for heartbeat"}
                  </span>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      <div className="card">
        <header>
          <h3>Active Per-IP Actions ({actions.length})</h3>
          <Link href="/investigate">Inspect Sessions</Link>
        </header>
        <div className="card-body">
          {actions.length === 0 ? (
            <div className="empty-state">
              No active adaptive actions enforced right now. Run a simulator scenario (e.g.{" "}
              <code>trapsig_sim.py demo plc-tamper</code>) to see live adaptation.
            </div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Attacker IP</th>
                    <th>Sensor</th>
                    <th>Device</th>
                    <th>Action</th>
                    <th>Context</th>
                    <th>Sensor Status</th>
                    <th>Expires</th>
                  </tr>
                </thead>
                <tbody>
                  {actions.map((act) => (
                    <tr key={act.action_id}>
                      <td>{act.src_ip}</td>
                      <td>{act.sensor_id}</td>
                      <td>{act.device_id}</td>
                      <td><strong>{act.action}</strong></td>
                      <td>{act.stage} | {act.area}</td>
                      <td>
                        <span className={`badge ${statusClass(act.status)}`}>
                          {act.status === "confirmed" ? "confirmed on sensor" : act.status}
                        </span>
                      </td>
                      <td>{act.expires_at}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <header>
          <h3>Decision Log ({decisions.length})</h3>
          <span className="muted">Each row records candidate scores, mode, confirmations, reward &amp; score change</span>
        </header>
        <div className="card-body">
          {decisions.length === 0 ? (
            <div className="empty-state">
              No decisions recorded yet. Decisions appear automatically within seconds after an attack triggers a rule.
            </div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Attacker</th>
                    <th>Context</th>
                    <th>Chosen Action</th>
                    <th>Candidates (Est.)</th>
                    <th>Confirmed Sensors</th>
                    <th>Outcome / Reward</th>
                    <th>Score Before &rarr; After</th>
                  </tr>
                </thead>
                <tbody>
                  {decisions.map((dec) => {
                    const confNames = Object.keys(dec.confirmed_sensors || {});
                    const unsupEntries = Object.entries(dec.unsupported_sensors || {});
                    return (
                      <tr key={dec.decision_id}>
                        <td>{dec.created_at}</td>
                        <td>{dec.src_ip}</td>
                        <td>
                          {dec.stage} | {dec.area.toUpperCase()}
                          <div className="muted" style={{ fontSize: 10 }}>
                            {dec.demo_mode ? "demo greedy" : dec.exploring ? "exploring" : "exploiting"}
                          </div>
                        </td>
                        <td><strong>{dec.chosen_action}</strong></td>
                        <td>
                          {dec.choices.map((c) => `${c.action}=${c.estimated_score.toFixed(2)}`).join(", ")}
                        </td>
                        <td>
                          {confNames.length > 0 ? (
                            <span className="badge ok">{confNames.join(", ")}</span>
                          ) : (
                            <span className="badge warn">awaiting sensor</span>
                          )}
                          {unsupEntries.length > 0 && (
                            <div className="muted" style={{ fontSize: 10, marginTop: 3 }}>
                              Unsupported: {unsupEntries.map(([s, why]) => `${s} (${why})`).join("; ")}
                            </div>
                          )}
                        </td>
                        <td>
                          <span className={`badge ${statusClass(dec.outcome)}`}>{dec.outcome}</span>
                          <div className="muted" style={{ fontSize: 10, marginTop: 3 }}>
                            {dec.reward !== null && dec.reward !== undefined
                              ? `reward=${dec.reward.toFixed(2)}`
                              : dec.outcome_note || `${dec.outcome_window_s}s window`}
                          </div>
                        </td>
                        <td>
                          {dec.score_before.toFixed(3)} &rarr;{" "}
                          {dec.score_after !== null && dec.score_after !== undefined ? dec.score_after.toFixed(3) : "-"}
                          {dec.score_updated && <span className="muted"> (updated)</span>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <header>
          <h3>Learned Action Scores (Baseline Simulation vs. Live Updates)</h3>
          <span className="muted">Reset clears live updates only; starting baseline scores stay documented</span>
        </header>
        <div className="card-body">
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Context</th>
                  <th>Action</th>
                  <th>Baseline Source</th>
                  <th>Starting Score</th>
                  <th>Live Updates</th>
                  <th>Current Score</th>
                </tr>
              </thead>
              <tbody>
                {scores.map((row) => (
                  <tr key={`${row.context}-${row.action}`}>
                    <td>{row.stage} | {row.area.toUpperCase()}</td>
                    <td><strong>{row.action}</strong></td>
                    <td>{row.baseline_source}</td>
                    <td>{row.baseline_score.toFixed(3)}</td>
                    <td>{row.live_updates}</td>
                    <td><strong>{row.current_score.toFixed(3)}</strong></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
