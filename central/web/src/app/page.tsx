"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ApiBanner } from "@/components/ApiBanner";
import type { AdaptationOverview, DetectionRecord, EngineStatusMap, SensorInfo, TrapEvent } from "@/lib/types";

const SLOTS = ["pi", "vm-a", "vm-b", "vm-c"];

function severityClass(sev: string): string {
  if (sev === "critical" || sev === "high") return "danger";
  if (sev === "medium") return "warn";
  return "neutral";
}

export default function OverviewPage() {
  const [sensors, setSensors] = useState<SensorInfo[]>([]);
  const [events, setEvents] = useState<TrapEvent[]>([]);
  const [detections, setDetections] = useState<DetectionRecord[]>([]);
  const [detectionsTotal, setDetectionsTotal] = useState<number>(0);
  const [engines, setEngines] = useState<EngineStatusMap | null>(null);
  const [adapt, setAdapt] = useState<AdaptationOverview | null>(null);
  const [ready, setReady] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [sRes, eRes, dRes, aRes] = await Promise.all([
          fetch("/api/sensors", { cache: "no-store" }),
          fetch("/api/events?limit=15", { cache: "no-store" }),
          fetch("/api/detections?limit=10", { cache: "no-store" }),
          fetch("/api/adaptation", { cache: "no-store" }),
        ]);
        if (!sRes.ok || !eRes.ok || !dRes.ok || !aRes.ok) throw new Error("Central API is temporarily unavailable — retrying...");
        const [sJson, eJson, dJson, aJson] = await Promise.all([
          sRes.json(),
          eRes.json(),
          dRes.json(),
          aRes.json(),
        ]);
        if (!active) return;
        setSensors(sJson.sensors || []);
        setEvents(eJson.events || []);
        setDetections(dJson.detections || []);
        setDetectionsTotal(typeof dJson.total === "number" ? dJson.total : (dJson.detections || []).length);
        setEngines(dJson.engines || null);
        setAdapt(aJson);
        setReady(true);
        setError(null);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to reach Central API");
      }
    }
    load();
    const timer = setInterval(load, 3000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  const byId = Object.fromEntries(sensors.map((s) => [s.sensor_id, s]));
  const onlineCount = sensors.filter((s) => s.online).length;
  const confirmedActionsCount = (adapt?.active_actions || []).filter((a) => a.status === "confirmed").length;
  const recentDecisions = (adapt?.decisions || []).slice(0, 6);

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Overview</p>
          <h2>System Overview</h2>
          <p className="lede">Live sensor health, active devices, detections, and confirmed adaptations.</p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          {adapt?.demo_mode && <span className="badge warn">Demo Mode ON</span>}
          <Link href="/honeypots">
            <button type="button">Manage Sensors</button>
          </Link>
        </div>
      </div>

      <ApiBanner error={error} ready={ready} />

      <div className="stat-row">
        <div className="stat">
          <small>Sensors Online</small>
          <strong>{onlineCount} / 4</strong>
          <span>pi, vm-a, vm-b, vm-c</span>
        </div>
        <div className="stat">
          <small>Recent Events</small>
          <strong>{events.length}</strong>
          <span>Latest batch loaded</span>
        </div>
        <div className="stat">
          <small>Detections</small>
          <strong>{detectionsTotal}</strong>
          <span>
            {engines
              ? [
                  engines.rules?.ready ? "Rules" : null,
                  engines.ml?.ready ? "ML" : "ML: not ready",
                  engines.anomaly?.ready ? "Anomaly" : "Anomaly: not ready",
                ]
                  .filter(Boolean)
                  .join(" + ")
              : "Rules engine checking"}
          </span>
        </div>
        <div className="stat">
          <small>Adaptations</small>
          <strong>{confirmedActionsCount}</strong>
          <span>{recentDecisions.length} total decision(s)</span>
        </div>
      </div>

      <div className="cards">
        {SLOTS.map((slot) => {
          const info = byId[slot];
          return (
            <div className="sensor-card" key={slot}>
              <header>
                <strong>{slot}</strong>
                {info ? (
                  <span className={`badge ${info.online ? "ok" : "danger"}`}>
                    {info.online ? "online" : "offline"}
                  </span>
                ) : (
                  <span className="badge neutral">not joined</span>
                )}
              </header>
              {info ? (
                <dl>
                  <dt>Lab IP</dt><dd>{info.lab_ip || "-"}</dd>
                  <dt>Device</dt><dd>{info.running_device || "none"}</dd>
                  <dt>Status</dt><dd>{info.device_status}</dd>
                  <dt>Memory</dt><dd>{info.memory_used_mb} / {info.memory_total_mb} MB</dd>
                </dl>
              ) : (
                <p className="muted">
                  Not joined yet. Open <Link href="/honeypots">Honeypots</Link> to add this sensor.
                </p>
              )}
            </div>
          );
        })}
      </div>

      <div className="card">
        <header>
          <h3>Latest Adaptations</h3>
          <Link href="/adaptive-defence">Open Adaptive Defence</Link>
        </header>
        <div className="card-body">
          {recentDecisions.length === 0 ? (
            <div className="empty-state">
              No adaptations triggered yet. When an attack detection triggers a response, the decision and sensor confirmation appear here.
            </div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Attacker</th>
                    <th>Context</th>
                    <th>Action</th>
                    <th>Confirmed Sensors</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {recentDecisions.map((dec) => {
                    const conf = Object.keys(dec.confirmed_sensors || {});
                    return (
                      <tr key={dec.decision_id}>
                        <td>{dec.created_at}</td>
                        <td>{dec.src_ip}</td>
                        <td>{dec.stage} | {dec.area.toUpperCase()}</td>
                        <td><strong>{dec.chosen_action}</strong></td>
                        <td>
                          <span className={`badge ${conf.length > 0 ? "ok" : "warn"}`}>
                            {conf.length > 0 ? conf.join(", ") : "pending"}
                          </span>
                        </td>
                        <td>{dec.outcome}{dec.reward !== null && dec.reward !== undefined ? ` (${dec.reward.toFixed(2)})` : ""}</td>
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
          <h3>Latest Detections</h3>
          <Link href="/investigate">Open Investigate</Link>
        </header>
        <div className="card-body">
          {detections.length === 0 ? (
            <div className="empty-state">
              No detections triggered yet. Run a simulator scenario or interact with an active honeypot, then inspect in{" "}
              <Link href="/investigate">Investigate</Link>.
            </div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Source IP</th>
                    <th>Severity</th>
                    <th>Stage</th>
                    <th>Rule</th>
                    <th>MITRE</th>
                    <th>Devices</th>
                    <th>Engines</th>
                  </tr>
                </thead>
                <tbody>
                  {detections.map((det) => (
                    <tr key={det.detection_id}>
                      <td>{det.detected_at}</td>
                      <td>{det.src_ip}</td>
                      <td><span className={`badge ${severityClass(det.severity)}`}>{det.severity}</span></td>
                      <td>{det.stage}</td>
                      <td>{det.rule_name}</td>
                      <td>{det.mitre_id}</td>
                      <td>{det.devices.join(", ")}</td>
                      <td>{det.engines.join(", ")}</td>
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
          <h3>Latest Events</h3>
          <Link href="/live-feed">Open Live Feed</Link>
        </header>
        <div className="card-body">
          {events.length === 0 ? (
            <div className="empty-state">
              No device events received yet. Join sensors on <Link href="/honeypots">Honeypots</Link>, then run preflight or visit a device IP.
            </div>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Sensor</th>
                    <th>Device</th>
                    <th>Source IP</th>
                    <th>Protocol</th>
                    <th>Event</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr key={ev.event_id}>
                      <td>{ev.event_time}</td>
                      <td>{ev.sensor_id}</td>
                      <td>{ev.device_id}</td>
                      <td>{ev.src_ip}</td>
                      <td>{ev.protocol}</td>
                      <td>{ev.event_type}</td>
                      <td className={`outcome ${ev.outcome}`}>{ev.outcome}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
