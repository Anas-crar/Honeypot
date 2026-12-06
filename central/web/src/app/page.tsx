"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { DetectionRecord, EngineStatusMap, SensorInfo, TrapEvent } from "@/lib/types";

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
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [sRes, eRes, dRes] = await Promise.all([
          fetch("/api/sensors", { cache: "no-store" }),
          fetch("/api/events?limit=15", { cache: "no-store" }),
          fetch("/api/detections?limit=10", { cache: "no-store" }),
        ]);
        if (!sRes.ok || !eRes.ok || !dRes.ok) throw new Error("Central API returned an error");
        const [sJson, eJson, dJson] = await Promise.all([sRes.json(), eRes.json(), dRes.json()]);
        if (!active) return;
        setSensors(sJson.sensors || []);
        setEvents(eJson.events || []);
        setDetections(dJson.detections || []);
        setDetectionsTotal(typeof dJson.total === "number" ? dJson.total : (dJson.detections || []).length);
        setEngines(dJson.engines || null);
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

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Overview</p>
          <h2>System Overview</h2>
          <p className="lede">Live sensor health, active devices, and recent detections.</p>
        </div>
        <Link href="/honeypots">
          <button type="button">Manage Sensors</button>
        </Link>
      </div>

      {error && <div className="error">{error}</div>}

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
          <span>{engines?.rules?.ready ? "YAML rules active (ML: not ready)" : "Rules engine checking"}</span>
        </div>
        <div className="stat">
          <small>Adaptations</small>
          <strong>0</strong>
          <span>Added in Stage 5</span>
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
