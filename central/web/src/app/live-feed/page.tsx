"use client";

import { useEffect, useState } from "react";
import { ApiBanner } from "@/components/ApiBanner";
import type { TrapEvent } from "@/lib/types";

const PROTOCOLS = [
  "http", "rtsp", "ssh", "telnet", "modbus", "ftp", "redis",
  "s7", "snmp", "atg", "enip", "bacnet", "coap", "vnc",
  "dns", "ssdp", "upnp", "mqtt", "printer", "sip", "tftp", "rdp",
];

export default function LiveFeedPage() {
  const [events, setEvents] = useState<TrapEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const [sensorFilter, setSensorFilter] = useState("");
  const [protocolFilter, setProtocolFilter] = useState("");
  const [srcIpFilter, setSrcIpFilter] = useState("");
  const [selected, setSelected] = useState<TrapEvent | null>(null);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (paused) return;
    let active = true;
    async function load() {
      try {
        const params = new URLSearchParams({ limit: "100" });
        if (sensorFilter) params.set("sensor_id", sensorFilter);
        if (protocolFilter) params.set("protocol", protocolFilter);
        if (srcIpFilter.trim()) params.set("src_ip", srcIpFilter.trim());
        const res = await fetch(`/api/events?${params.toString()}`, { cache: "no-store" });
        if (!res.ok) throw new Error(`Central API temporarily unavailable (${res.status}) — retrying...`);
        const data = await res.json();
        if (active) {
          setEvents(data.events || []);
          setReady(true);
          setError(null);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to load events");
      }
    }
    load();
    const timer = setInterval(load, 2000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [paused, sensorFilter, protocolFilter, srcIpFilter]);

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Live Feed</p>
          <h2>Live Event Stream</h2>
          <p className="lede">Real-time telemetry forwarded from active sensors (polls every 2 s).</p>
        </div>
        <button type="button" className={paused ? "warn" : ""} onClick={() => setPaused((p) => !p)}>
          {paused ? "Resume Stream" : "Pause Stream"}
        </button>
      </div>

      <ApiBanner error={error} ready={ready} />

      <div className="filters">
        <select value={sensorFilter} onChange={(e) => setSensorFilter(e.target.value)}>
          <option value="">All Sensors</option>
          <option value="pi">pi</option>
          <option value="vm-a">vm-a</option>
          <option value="vm-b">vm-b</option>
          <option value="vm-c">vm-c</option>
        </select>
        <select value={protocolFilter} onChange={(e) => setProtocolFilter(e.target.value)}>
          <option value="">All Protocols</option>
          {PROTOCOLS.map((p) => (
            <option key={p} value={p}>{p}</option>
          ))}
        </select>
        <input
          placeholder="Filter by Source IP (e.g. 10.113.137.48)"
          value={srcIpFilter}
          onChange={(e) => setSrcIpFilter(e.target.value)}
        />
      </div>

      {events.length === 0 ? (
        <div className="empty-state">
          No matching events yet. Once a sensor is joined and visited, events appear here within 5 seconds.
        </div>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Event Time</th>
                <th>Sensor</th>
                <th>Device</th>
                <th>Source IP</th>
                <th>Port</th>
                <th>Protocol</th>
                <th>Type</th>
                <th>Outcome</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => {
                const summary = [ev.method, ev.path, ev.username ? `user=${ev.username}` : ""].filter(Boolean).join(" ") || "-";
                return (
                  <tr key={ev.event_id} onClick={() => setSelected(ev)} style={{ cursor: "pointer" }}>
                    <td>{ev.event_time}</td>
                    <td>{ev.sensor_id}</td>
                    <td>{ev.device_id}</td>
                    <td>{ev.src_ip}</td>
                    <td>{ev.dst_port ?? "-"}</td>
                    <td>{ev.protocol}</td>
                    <td>{ev.event_type}</td>
                    <td className={`outcome ${ev.outcome}`}>{ev.outcome}</td>
                    <td>{summary}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {selected && (
        <div className="card" style={{ marginTop: 12 }}>
          <header>
            <h3>Event Detail &middot; {selected.event_id}</h3>
            <button type="button" onClick={() => setSelected(null)}>Close</button>
          </header>
          <div className="card-body">
            <pre className="code-box">{JSON.stringify(selected, null, 2)}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
