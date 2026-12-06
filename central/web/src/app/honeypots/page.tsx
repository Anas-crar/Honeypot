"use client";

import { useEffect, useState } from "react";
import type { JoinCodeResult, SensorInfo } from "@/lib/types";

const SLOTS = ["pi", "vm-a", "vm-b", "vm-c"];

export default function HoneypotsPage() {
  const [sensors, setSensors] = useState<SensorInfo[]>([]);
  const [joinResult, setJoinResult] = useState<JoinCodeResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function refreshSensors() {
    try {
      const res = await fetch("/api/sensors", { cache: "no-store" });
      if (!res.ok) throw new Error(`API returned ${res.status}`);
      const data = await res.json();
      setSensors(data.sensors || []);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sensors");
    }
  }

  useEffect(() => {
    refreshSensors();
    const timer = setInterval(refreshSensors, 3000);
    return () => clearInterval(timer);
  }, []);

  async function createJoinCode(sensorId: string) {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/join-codes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sensor_id: sensorId }),
      });
      if (!res.ok) throw new Error(`Failed to generate join code (${res.status})`);
      setJoinResult(await res.json());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create join code");
    } finally {
      setBusy(false);
    }
  }

  const byId = Object.fromEntries(sensors.map((s) => [s.sensor_id, s]));

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Honeypots</p>
          <h2>Sensors &amp; Active Devices</h2>
          <p className="lede">Four sensors run one device at a time. Stage 1 supports joining the Pi running ip-camera.</p>
        </div>
        <button type="button" disabled={busy} onClick={() => createJoinCode("pi")}>
          {busy ? "Generating..." : "Add Sensor (Pi)"}
        </button>
      </div>

      {error && <div className="error">{error}</div>}

      {joinResult && (
        <div className="card">
          <header>
            <h3>One-Time Join Command for {joinResult.sensor_id}</h3>
            <button type="button" onClick={() => setJoinResult(null)}>Dismiss</button>
          </header>
          <div className="card-body">
            <p className="muted" style={{ marginBottom: 8 }}>
              Run this on the <strong>{joinResult.sensor_id}</strong> machine (verifies Central TLS fingerprint before running sudo). Expires at {joinResult.expires_at}:
            </p>
            <pre className="code-box">{joinResult.join_command}</pre>
          </div>
        </div>
      )}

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
                  <dt>Arch</dt><dd>{info.arch}</dd>
                  <dt>Desired</dt><dd>{info.desired_device || "none"}</dd>
                  <dt>Running</dt><dd>{info.running_device || "none"}</dd>
                  <dt>Status</dt><dd>{info.device_status}</dd>
                  <dt>Memory</dt><dd>{info.memory_used_mb} / {info.memory_total_mb} MB</dd>
                </dl>
              ) : (
                <p className="muted">
                  {slot === "pi"
                    ? "Click Add Sensor (Pi) above to join your Raspberry Pi."
                    : "Sensor VMs A, B, and C are added in Stage 3."}
                </p>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
