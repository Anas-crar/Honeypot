"use client";

import { useEffect, useState } from "react";
import type { DeviceCatalogItem, JoinCodeResult, SensorInfo } from "@/lib/types";

const SLOTS = ["pi", "vm-a", "vm-b", "vm-c"];

interface SettingsDraft {
  hostname: string;
  serial: string;
  username: string;
  password: string;
}

export default function HoneypotsPage() {
  const [sensors, setSensors] = useState<SensorInfo[]>([]);
  const [devices, setDevices] = useState<DeviceCatalogItem[]>([]);
  const [newSlot, setNewSlot] = useState<string>("pi");
  const [joinResult, setJoinResult] = useState<JoinCodeResult | null>(null);
  const [editingSlot, setEditingSlot] = useState<string | null>(null);
  const [assignChoice, setAssignChoice] = useState<Record<string, string>>({});
  const [drafts, setDrafts] = useState<Record<string, SettingsDraft>>({});
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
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

  async function loadDevices() {
    try {
      const res = await fetch("/api/devices", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      setDevices(data.devices || []);
    } catch {
      // Devices catalog retry happens on page reload.
    }
  }

  useEffect(() => {
    refreshSensors();
    loadDevices();
    const timer = setInterval(refreshSensors, 3000);
    return () => clearInterval(timer);
  }, []);

  async function createJoinCode(sensorId: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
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

  async function assignDevice(sensorId: string, deviceId: string | null) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const info = sensors.find((s) => s.sensor_id === sensorId);
      const res = await fetch(`/api/sensors/${sensorId}/assign`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ device_id: deviceId, overrides: info?.overrides || {} }),
      });
      if (!res.ok) throw new Error(`Assign failed (${res.status})`);
      setNotice(deviceId ? `Assigned ${deviceId} to ${sensorId}.` : `Stopped device on ${sensorId}.`);
      await refreshSensors();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to assign device");
    } finally {
      setBusy(false);
    }
  }

  function openSettingsEditor(info: SensorInfo) {
    if (editingSlot === info.sensor_id) {
      setEditingSlot(null);
      return;
    }
    setDrafts((prev) => ({
      ...prev,
      [info.sensor_id]: {
        hostname: info.overrides?.hostname || "",
        serial: info.overrides?.serial || "",
        username: info.overrides?.credentials?.username || "",
        password: "",
      },
    }));
    setEditingSlot(info.sensor_id);
  }

  async function saveSettings(sensorId: string) {
    const draft = drafts[sensorId];
    if (!draft) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/sensors/${sensorId}/settings`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(draft),
      });
      if (!res.ok) throw new Error(`Failed to update settings (${res.status})`);
      setEditingSlot(null);
      setNotice(`Saved override settings for ${sensorId}. Sensor will apply on next heartbeat.`);
      await refreshSensors();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save settings");
    } finally {
      setBusy(false);
    }
  }

  const byId = Object.fromEntries(sensors.map((s) => [s.sensor_id, s]));
  const defaultDeviceId = devices[0]?.id || "ip-camera";

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Honeypots</p>
          <h2>Sensors &amp; Active Devices</h2>
          <p className="lede">Four sensors run one device each at a time. Assign a device or override hostname, serial, and credentials.</p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <select aria-label="Sensor slot" value={newSlot} onChange={(e) => setNewSlot(e.target.value)}>
            {SLOTS.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <button type="button" disabled={busy} onClick={() => createJoinCode(newSlot)}>
            {busy ? "Working..." : `Add Sensor (${newSlot})`}
          </button>
        </div>
      </div>

      {error && <div className="error">{error}</div>}
      {notice && (
        <div className="card" style={{ borderColor: "#2a6e59" }}>
          <div className="card-body" style={{ color: "#9ee8ce", padding: "9px 12px" }}>{notice}</div>
        </div>
      )}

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
          const selectedDev = assignChoice[slot] ?? info?.desired_device ?? defaultDeviceId;
          const draft = drafts[slot];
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
                <>
                  <dl>
                    <dt>Lab IP</dt><dd>{info.lab_ip || "-"}</dd>
                    <dt>Lab MAC</dt><dd>{info.lab_mac || "-"}</dd>
                    <dt>Arch</dt><dd>{info.arch}</dd>
                    <dt>Desired</dt><dd>{info.desired_device || "none"}</dd>
                    <dt>Running</dt><dd>{info.running_device || "none"}</dd>
                    <dt>Status</dt><dd>{info.device_status}</dd>
                    <dt>Memory</dt><dd>{info.memory_used_mb} / {info.memory_total_mb} MB</dd>
                  </dl>
                  <div style={{ display: "flex", gap: 6, marginTop: 12, flexWrap: "wrap" }}>
                    <select
                      aria-label={`Select device for ${slot}`}
                      value={selectedDev}
                      onChange={(e) => setAssignChoice((prev) => ({ ...prev, [slot]: e.target.value }))}
                      style={{ flex: "1 1 120px" }}
                    >
                      {devices.length === 0 ? (
                        <option value="ip-camera">ip-camera</option>
                      ) : (
                        devices.map((d) => (
                          <option key={d.id} value={d.id}>{d.id} ({d.model})</option>
                        ))
                      )}
                    </select>
                    <button type="button" disabled={busy} onClick={() => assignDevice(slot, selectedDev)}>
                      Assign
                    </button>
                    {info.desired_device && (
                      <button type="button" className="warn" disabled={busy} onClick={() => assignDevice(slot, null)}>
                        Stop
                      </button>
                    )}
                    <button type="button" disabled={busy} onClick={() => openSettingsEditor(info)}>
                      {editingSlot === slot ? "Close" : "Settings"}
                    </button>
                  </div>
                  {editingSlot === slot && draft && (
                    <div style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--border)", display: "grid", gap: 8 }}>
                      <input
                        placeholder="Hostname override (blank keeps current)"
                        value={draft.hostname}
                        onChange={(e) => setDrafts((p) => ({ ...p, [slot]: { ...draft, hostname: e.target.value } }))}
                      />
                      <input
                        placeholder="Serial override (blank keeps current)"
                        value={draft.serial}
                        onChange={(e) => setDrafts((p) => ({ ...p, [slot]: { ...draft, serial: e.target.value } }))}
                      />
                      <input
                        placeholder="Username override (blank keeps current)"
                        value={draft.username}
                        onChange={(e) => setDrafts((p) => ({ ...p, [slot]: { ...draft, username: e.target.value } }))}
                      />
                      <input
                        type="password"
                        placeholder="Password override (blank keeps current)"
                        value={draft.password}
                        onChange={(e) => setDrafts((p) => ({ ...p, [slot]: { ...draft, password: e.target.value } }))}
                      />
                      <button type="button" disabled={busy} onClick={() => saveSettings(slot)}>
                        Save Overrides
                      </button>
                    </div>
                  )}
                </>
              ) : (
                <div style={{ display: "grid", gap: 10 }}>
                  <p className="muted">
                    {slot === "pi" || slot === "vm-a"
                      ? `Sensor ${slot} is not joined yet.`
                      : `Sensor ${slot} is ready to join when provisioned.`}
                  </p>
                  <button type="button" disabled={busy} onClick={() => createJoinCode(slot)}>
                    Generate Join Command
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
