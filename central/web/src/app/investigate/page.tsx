export default function InvestigatePage() {
  return (
    <div>
      <div className="page-header">
        <div>
          <p className="eyebrow">Operations &middot; Investigate</p>
          <h2>Attacker Investigation</h2>
          <p className="lede">Sessions, rules, and attacker timelines will be added in Stage 4.</p>
        </div>
      </div>
      <div className="empty-state">
        No detection sessions yet. Use <strong>Live Feed</strong> to inspect raw incoming events in Stage 1.
      </div>
    </div>
  );
}
