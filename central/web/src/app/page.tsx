"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { SensorInfo, TrapEvent } from "@/lib/types";

const SLOTS = ["pi", "vm-a", "vm-b", "vm-c"];

export default function OverviewPage() {
  const [sensors, setSensors] = useState<SensorInfo[]>([]);
  const [events, setEvents] = useState<TrapEvent[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [sRes, eRes] = await Promise.all([
          fetch("/api/sensors", { cache: "no-store" }),
          fetch("/api/events?limit=15", { cache: "no-store" }),
        ]);
        if (!sRes.ok || !eRes.ok) throw new Error("Central API returned an error");
        const sJson = await sRes.json();
        const eJson = await eRes.json();
        if (!active) return;
        setSensors(sJson.sensors || []);
        setEvents(eJson.events || []);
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
          <p className="lede">Live sensor health, active devices, and recent telemetry.</p>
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
          <strong>0</strong>
          <span>Added in Stage 4</span>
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
          <h3>Latest Events</h3>
          <Link href="/live-feed">Open Live Feed</Link>
        </header>
        <div className="card-body">
          {events.length === 0 ? (
            <div className="empty-state">
              No device events received yet. Join the Pi on <Link href="/honeypots">Honeypots</Link>, then visit its IP in a browser.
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
