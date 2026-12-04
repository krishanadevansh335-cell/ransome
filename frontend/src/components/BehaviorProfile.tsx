// Instrument Panel Editorial: horizontal behavioral spectrum answers how abnormal the system is.
export default function BehaviorProfile({ metrics, risk, features, riskLevel = "LOW" }: any) {
  // Priority: 1. latest prediction Layer-2 features, 2. metrics data fallback, 3. zero
  const feat = features || {};
  const hasFeatures = Object.keys(feat).length > 0;

  const filesModified = Number(feat.files_modified ?? 0);
  const filesCreated = Number(feat.files_created ?? 0);
  const filesRenamed = Number(feat.files_renamed ?? 0);
  const filesDeleted = Number(feat.files_deleted ?? 0);
  const eventsPerSec = feat.events_per_second != null ? Number(feat.events_per_second) : 0;
  const uniqueFiles = Number(feat.unique_files_affected ?? 0);

  // Dynamic denominator based on largest current count metric (minimum 10 to avoid 100% bars on a single event)
  const maxCount = Math.max(filesModified, filesCreated, filesRenamed, filesDeleted, uniqueFiles, 10);

  // Separate normalization for events_per_second
  const maxRate = Math.max(eventsPerSec, 5.0);

  const displayMetrics = hasFeatures
    ? [
        {
          label: "Files modified",
          value: filesModified,
          pct: Math.min((filesModified / maxCount) * 100, 100),
        },
        {
          label: "Files created",
          value: filesCreated,
          pct: Math.min((filesCreated / maxCount) * 100, 100),
        },
        {
          label: "Files renamed",
          value: filesRenamed,
          pct: Math.min((filesRenamed / maxCount) * 100, 100),
        },
        {
          label: "Files deleted",
          value: filesDeleted,
          pct: Math.min((filesDeleted / maxCount) * 100, 100),
        },
        {
          label: "Events / second",
          value: eventsPerSec.toFixed(2),
          pct: Math.min((eventsPerSec / maxRate) * 100, 100),
        },
        {
          label: "Unique files",
          value: uniqueFiles,
          pct: Math.min((uniqueFiles / maxCount) * 100, 100),
        },
      ]
    : Array.isArray(metrics) && metrics.length > 0
    ? metrics
    : [
        { label: "Files modified", value: 0, pct: 0 },
        { label: "Files created", value: 0, pct: 0 },
        { label: "Files renamed", value: 0, pct: 0 },
        { label: "Files deleted", value: 0, pct: 0 },
        { label: "Events / second", value: "0.00", pct: 0 },
        { label: "Unique files", value: 0, pct: 0 },
      ];


  const levelStr = String(riskLevel).toUpperCase();
  const numRisk = Number(risk) || 0;

  // SAFE + LOW -> WITHIN RANGE, GUARDED -> ELEVATED, HIGH / CRITICAL -> ABNORMAL
  let stateLabel = "WITHIN RANGE";
  let stateClass = "safe";

  if (levelStr === "CRITICAL" || levelStr === "HIGH" || numRisk >= 60) {
    stateLabel = "ABNORMAL";
    stateClass = "threat";
  } else if (levelStr === "GUARDED" || levelStr === "SUSPICIOUS" || (numRisk >= 25 && numRisk < 60)) {
    stateLabel = "ELEVATED";
    stateClass = "suspicious";
  } else {
    stateLabel = "WITHIN RANGE";
    stateClass = "safe";
  }

  return (
    <section className="behavior-panel panel-line">
      <div className="panel-heading">
        <div>
          <div className="section-kicker">
            <span className={`signal-dot ${stateClass === 'threat' ? 'red' : stateClass === 'suspicious' ? 'amber' : 'safe'}`} /> Behavior profile
          </div>
          <h2>Activity signature</h2>
        </div>
        <span className={`profile-state ${stateClass}`}>
          {stateLabel}
        </span>
      </div>
      <p className="panel-note">
        Current machine behavior measured against the MLRan baseline.
      </p>
      <div className="metric-list">
        {displayMetrics.map((metric: any) => (
          <div className="metric-row" key={metric.label}>
            <div className="metric-label">
              <span>{metric.label}</span>
              <b>{metric.value}</b>
            </div>
            <div className="metric-bar">
              <span
                style={{
                  width: `${
                    metric.pct != null
                      ? metric.pct
                      : Math.min(Number(metric.value) || 0, 100)
                  }%`,
                }}
              />
            </div>
          </div>
        ))}
      </div>
      <div className="profile-foot">
        <span>Baseline</span>
        <span>Observed profile</span>
        <span>100</span>
      </div>
    </section>
  );
}
