"use client";

interface ApiBannerProps {
  error: string | null;
  ready: boolean;
}

export function ApiBanner({ error, ready }: ApiBannerProps) {
  if (!error) return null;
  if (!ready) {
    return (
      <div className="card" style={{ borderColor: "#d7a548", marginBottom: 14 }}>
        <div className="card-body" style={{ color: "#f6d58e", padding: "9px 12px" }}>
          Starting Central services and waiting for Elasticsearch — retrying automatically...
        </div>
      </div>
    );
  }
  return <div className="error">{error}</div>;
}
