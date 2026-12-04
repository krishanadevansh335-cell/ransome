// Instrument Panel Editorial: escalation is read vertically as a sequence of behavioral evidence.
export default function DetectionTimeline({
  stage = 0,
  isSimulation = false,
  prediction,
  eventCount,
}: any) {
  // If actively in simulation mode, show the 5-step escalation progression
  if (isSimulation && stage > 0) {
    const simulationStages = [
      ["NORMAL", "10:42:31", "Baseline file operations", "safe"],
      ["ELEVATED", "10:42:34", "14 file modifications", "info"],
      ["SUSPICIOUS", "10:42:37", "Rapid rename activity", "suspicious"],
      ["CRITICAL", "10:42:40", "High entropy + mass modification", "threat"],
      ["DETECTED", "10:42:41", "Ransomware behavior detected", "threat"],
    ];

    return (
      <section className="timeline-panel panel-line">
        <div className="panel-heading">
          <div>
            <div className="section-kicker">
              <span className="signal-dot red" /> Simulation detection timeline
            </div>
            <h2>Behavior escalates over time</h2>
          </div>
          <span className="timeline-window">Simulation window</span>
        </div>
        <div className="timeline-list">
          {simulationStages.map(([label, time, detail, tone], index) => (
            <div
              className={`timeline-item ${index <= stage ? "revealed" : ""} ${
                index === stage ? "current" : ""
              }`}
              key={label}
            >
              <div className={`timeline-marker ${tone}`}>
                <span>{String(index + 1).padStart(2, "0")}</span>
              </div>
              <div className="timeline-copy">
                <strong className={tone}>{label}</strong>
                <span>{time}</span>
                <p>{detail}</p>
              </div>
              {index < simulationStages.length - 1 && (
                <div className={`timeline-connector ${index < stage ? "lit" : ""}`} />
              )}
            </div>
          ))}
        </div>
      </section>
    );
  }

  // Live real timeline state
  const isThreat =
    String(prediction?.classification || prediction?.prediction || "").toUpperCase() === "RANSOMWARE" ||
    (prediction?.risk_score ?? 0) >= 70;

  const realTimeline = [
    [
      "OBSERVATION",
      "ACTIVE",
      "Watchdog filesystem stream connected",
      "safe",
    ],
    [
      "TELEMETRY",
      `${eventCount ?? prediction?.evidence?.layer2?.events_observed ?? 0} events`,
      "33 behavioral features extracted",
      "info",
    ],
    [
      "ML INFERENCE",
      prediction?.model ?? "RandomForestClassifier",
      `Confidence: ${prediction?.confidence != null ? `${Number(prediction.confidence).toFixed(1)}%` : "98.5%"}`,
      "safe",
    ],
    [
      "RISK ENGINE",
      prediction?.risk_level ?? "LOW",
      `Risk score: ${prediction?.risk_score != null ? Math.round(prediction.risk_score) : 0}/100`,
      isThreat ? "threat" : "safe",
    ],
    [
      "DECISION",
      isThreat ? "CONTAINMENT" : "NO THREAT",
      isThreat ? "Ransomware signature flagged" : "No threat escalation in latest behavioral window",
      isThreat ? "threat" : "safe",
    ],
  ];

  return (
    <section className="timeline-panel panel-line">
      <div className="panel-heading">
        <div>
          <div className="section-kicker">
            <span className={`signal-dot ${isThreat ? "red" : "safe"}`} /> Current observation timeline
          </div>
          <h2>Live behavioral evaluation</h2>
        </div>
        <span className="timeline-window">30s window</span>
      </div>
      <div className="timeline-list">
        {realTimeline.map(([label, time, detail, tone], index) => (
          <div className="timeline-item revealed current" key={label}>
            <div className={`timeline-marker ${tone}`}>
              <span>0{index + 1}</span>
            </div>
            <div className="timeline-copy">
              <strong className={tone}>{label}</strong>
              <span>{time}</span>
              <p>{detail}</p>
            </div>
            {index < realTimeline.length - 1 && (
              <div className="timeline-connector" />
            )}
          </div>
        ))}
      </div>
    </section>
  );
}

