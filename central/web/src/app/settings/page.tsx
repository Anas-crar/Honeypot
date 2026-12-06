"use client";

import { useEffect, useState } from "react";

export default function SettingsPage() {
  const [health, setHealth] = useState<{ status: string; central_lab_ip: string; host_only_ip: string } | null>(null);

  useEffect(() => {
    fetch("/health", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => setHealth(d))
      .catch(() => setHealth(null));
  }, []);

  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Settings</p>
          <h2>System Settings &amp; Network</h2>
          <p className="lede">Central addresses detected automatically; simulator pack and ML controls arrive in later stages.</p>
        </div>
      </div>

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
    </div>
  );
}
