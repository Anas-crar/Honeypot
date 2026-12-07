"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { ApiBanner } from "@/components/ApiBanner";
import type { EngineStatusMap, SessionDetail, SessionSummary } from "@/lib/types";

function severityBadge(sev: string): string {
  if (sev === "critical" || sev === "high") return "danger";
  if (sev === "medium") return "warn";
  if (sev === "low") return "neutral";
  return "ok";
}

export default function InvestigatePage() {
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [engines, setEngines] = useState<EngineStatusMap | null>(null);
  const [ruleCount, setRuleCount] = useState<number>(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [ipFilter, setIpFilter] = useState<string>("");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [ready, setReady] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    try {
      const res = await fetch("/api/sessions", { cache: "no-store" });
      if (!res.ok) throw new Error("Failed to fetch sessions");
      const data = await res.json();
      const list: SessionSummary[] = data.sessions || [];
      setSessions(list);
      setEngines(data.engines || null);
      setRuleCount(data.rule_count || 0);
      setReady(true);
      setError(null);
      setSelectedId((prev) => {
        if (prev && list.some((s) => s.session_id === prev)) return prev;
        return list.length > 0 ? list[0].session_id : null;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sessions");
    }
  }, []);

  useEffect(() => {
    loadSessions();
    const timer = setInterval(loadSessions, 4000);
    return () => clearInterval(timer);
  }, [loadSessions]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let active = true;
    fetch(`/api/sessions/${encodeURIComponent(selectedId)}`, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (active) setDetail(d);
      })
      .catch(() => {
        if (active) setDetail(null);
      });
    return () => {
      active = false;
    };
  }, [selectedId, sessions]);

  const filtered = sessions.filter((s) => {
    const q = ipFilter.trim().toLowerCase();
    if (q && !s.src_ip.toLowerCase().includes(q) && !s.devices.join(",").toLowerCase().includes(q)) {
      return false;
    }
    if (severityFilter === "detected" && s.detection_count === 0) return false;
    if (severityFilter === "high" && !["high", "critical"].includes(s.highest_severity)) return false;
    return true;
  });

  const linkedEventIds = new Set<string>(
    (detail?.detections || []).flatMap((d) => d.event_ids || []),
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Investigate</p>
          <h2>Attacker Sessions &amp; Timeline</h2>
          <p className="lede">One session clusters a source IP across all four sensors and updates live while open.</p>
        </div>
        <button type="button" onClick={loadSessions}>Refresh</button>
      </div>

      {engines && (
        <div className="status-pills">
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
      )}

      <ApiBanner error={error} ready={ready} />

      <div className="filters">
        <input
          placeholder="Filter by Source IP or Device..."
          value={ipFilter}
          onChange={(e) => setIpFilter(e.target.value)}
        />
        <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
          <option value="all">All sessions ({sessions.length})</option>
          <option value="detected">With detections only</option>
          <option value="high">High or Critical only</option>
        </select>
      </div>

      {filtered.length === 0 ? (
        <div className="empty-state">
          No attacker sessions found yet. Export <code>lab.json</code> in <Link href="/settings">Settings</Link> and run{" "}
          <code>trapsig_sim.py run recon</code> or another scenario.
        </div>
      ) : (
        <div className="investigate-grid">
          <div className="card">
            <header>
              <h3>Sessions ({filtered.length})</h3>
              <span className="muted">Click a row to inspect timeline</span>
            </header>
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Source IP</th>
                    <th>State</th>
                    <th>Severity</th>
                    <th>Stage</th>
                    <th>Devices</th>
                    <th>Events</th>
                    <th>Hits</th>
                    <th>Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((s) => (
                    <tr
                      key={s.session_id}
                      className={`row-btn ${selectedId === s.session_id ? "selected-row" : ""}`}
                      onClick={() => setSelectedId(s.session_id)}
                    >
                      <td>{s.src_ip}</td>
                      <td>
                        <span className={`badge ${s.status === "open" ? "ok" : "neutral"}`}>{s.status}</span>
                      </td>
                      <td>
                        <span className={`badge ${severityBadge(s.highest_severity)}`}>
                          {s.highest_severity}
                        </span>
                      </td>
                      <td>{s.attack_stage}</td>
                      <td>{s.devices.join(", ")}</td>
                      <td>{s.event_count}</td>
                      <td>{s.detection_count}</td>
                      <td>{s.last_seen}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <header>
              <h3>{detail ? `Timeline: ${detail.session.src_ip}` : "Session Details"}</h3>
              {detail && (
                <span className={`badge ${detail.session.status === "open" ? "ok" : "neutral"}`}>
                  {detail.session.status} &middot; {detail.session.duration_seconds}s
                </span>
              )}
            </header>
            <div className="card-body">
              {!detail ? (
                <div className="empty-state">Select a session from the list to view linked detections and events.</div>
              ) : (
                <div className="timeline-list">
                  <dl>
                    <dt>Session ID</dt><dd>{detail.session.session_id}</dd>
                    <dt>Engines</dt><dd>{detail.session.engines_agreed.length ? detail.session.engines_agreed.join(", ") : "none (benign/unmatched)"}</dd>
                    <dt>MITRE IDs</dt><dd>{detail.session.mitre_ids.length ? detail.session.mitre_ids.join(", ") : "none"}</dd>
                    <dt>First / Last</dt><dd>{detail.session.first_seen} &rarr; {detail.session.last_seen}</dd>
                    {detail.session.ml_prediction && (
                      <>
                        <dt>ML Prediction</dt>
                        <dd>
                          <strong>{detail.session.ml_prediction.predicted_stage}</strong>{" "}
                          ({(detail.session.ml_prediction.confidence * 100).toFixed(0)}% &middot;{" "}
                          {detail.session.ml_prediction.training_label})
                          {detail.session.ml_prediction.top_features.length > 0 && (
                            <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>
                              Main features:{" "}
                              {detail.session.ml_prediction.top_features
                                .map((f) => `${f.label}: ${f.value}`)
                                .join(" · ")}
                            </div>
                          )}
                        </dd>
                      </>
                    )}
                    {detail.session.anomaly && (
                      <>
                        <dt>Anomaly</dt>
                        <dd>
                          <span className={`badge ${detail.session.anomaly.is_anomaly ? "warn" : "ok"}`}>
                            {detail.session.anomaly.is_anomaly
                              ? `Unusual behaviour (score ${detail.session.anomaly.anomaly_score.toFixed(3)})`
                              : `Normal (score ${detail.session.anomaly.anomaly_score.toFixed(3)})`}
                          </span>
                          {detail.session.anomaly.is_anomaly && detail.session.anomaly.top_features.length > 0 && (
                            <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>
                              Deviations:{" "}
                              {detail.session.anomaly.top_features
                                .map((f) => `${f.label}: ${f.value}`)
                                .join(" · ")}
                            </div>
                          )}
                        </dd>
                      </>
                    )}
                  </dl>

                  <p className="eyebrow" style={{ marginTop: 8 }}>Detections ({detail.detections.length})</p>
                  {detail.detections.length === 0 ? (
                    <div className="empty-state">No rules, ML attack class, or anomaly triggered on this session.</div>
                  ) : (
                    detail.detections.map((det) => (
                      <div className="timeline-entry detection" key={det.detection_id}>
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginBottom: 4 }}>
                          <strong>
                            {det.rule_name}
                            {det.mitre_id && det.mitre_id !== "-" ? ` (${det.mitre_id})` : ""}
                          </strong>
                          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                            <span className="badge neutral">{det.engines.join(" + ")}</span>
                            <span className={`badge ${severityBadge(det.severity)}`}>{det.severity}</span>
                          </div>
                        </div>
                        <div className="muted" style={{ marginBottom: 4 }}>
                          {det.reason}
                        </div>
                        <div className="muted" style={{ fontSize: 11 }}>
                          Stage: {det.stage} &middot; Tactic: {det.mitre_tactic} &middot; Linked events: {det.event_ids.length}
                        </div>
                      </div>
                    ))
                  )}

                  <p className="eyebrow" style={{ marginTop: 8 }}>Adaptation Decisions ({(detail.decisions || []).length})</p>
                  {(detail.decisions || []).length === 0 ? (
                    <div className="empty-state">No adaptive actions recorded for this attacker IP yet.</div>
                  ) : (
                    (detail.decisions || []).map((dec) => {
                      const conf = Object.keys(dec.confirmed_sensors || {});
                      return (
                        <div className="timeline-entry" style={{ borderLeft: "3px solid var(--cyan)" }} key={dec.decision_id}>
                          <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginBottom: 4 }}>
                            <strong>Action: {dec.chosen_action} ({dec.stage} | {dec.area.toUpperCase()})</strong>
                            <span className={`badge ${conf.length > 0 ? "ok" : "warn"}`}>
                              {conf.length > 0 ? `confirmed: ${conf.join(", ")}` : "pending sensor"}
                            </span>
                          </div>
                          <div className="muted" style={{ marginBottom: 4 }}>{dec.reason}</div>
                          <div className="muted" style={{ fontSize: 11 }}>
                            Outcome: {dec.outcome}
                            {dec.reward !== null && dec.reward !== undefined ? ` (reward=${dec.reward.toFixed(2)})` : ""}
                            {" · "}Score: {dec.score_before.toFixed(3)} &rarr;{" "}
                            {dec.score_after !== null && dec.score_after !== undefined ? dec.score_after.toFixed(3) : "-"}
                          </div>
                        </div>
                      );
                    })
                  )}

                  <p className="eyebrow" style={{ marginTop: 8 }}>Raw Event Timeline ({detail.events.length})</p>
                  {detail.events.map((ev) => {
                    const isLinked = linkedEventIds.has(ev.event_id);
                    return (
                      <div className={`timeline-entry ${isLinked ? "linked" : ""}`} key={ev.event_id}>
                        <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                          <span>
                            <strong>{ev.protocol}</strong> / {ev.event_type} ({ev.device_id})
                          </span>
                          <span className={`outcome ${ev.outcome}`}>{ev.outcome}</span>
                        </div>
                        <div className="muted" style={{ fontSize: 11, marginTop: 3 }}>
                          {ev.event_time}
                          {ev.path ? ` · path=${ev.path}` : ""}
                          {ev.command ? ` · cmd=${ev.command}` : ""}
                          {ev.username ? ` · user=${ev.username}` : ""}
                          {isLinked ? " · [TRIGGERED RULE]" : ""}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
