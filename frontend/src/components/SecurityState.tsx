// Instrument Panel Editorial: behavior first and typographic status over KPI-card conventions.
import { Activity, Cpu, Eye, ShieldCheck, ShieldAlert } from "lucide-react";
import RiskIndicator from "./RiskIndicator";

export default function SecurityState({ risk = 0, confidence, riskLevel = "LOW", classification = "SAFE", watchdogActive = true }: any) {
  const isDanger = risk >= 70 || riskLevel === "CRITICAL" || (classification && classification !== "SAFE" && classification !== "NORMAL");
  const isGuarded = (risk >= 40 && risk < 70) || riskLevel === "GUARDED" || riskLevel === "HIGH";

  const statusLabel = isDanger ? "THREAT" : isGuarded ? "GUARDED" : "PROTECTED";
  const subtitle = isDanger
    ? "Ransomware behavior is actively suspected"
    : isGuarded
    ? "Elevated behavioral activity detected — monitoring closely"
    : "Behavior risk is currently low";

  const stateClass = isDanger ? "danger" : isGuarded ? "suspicious" : "safe";

  return (
    <section className={`security-state ${isDanger ? "danger" : ""}`}>
      <div className="section-kicker">
        <span className={`signal-dot ${isDanger ? "red" : isGuarded ? "amber" : ""}`} /> Live security state{" "}
        <span className="rule" />
      </div>
      <div className="state-main">
        <div>
          <p className="eyebrow">System status</p>
          <h1 className={stateClass}>{statusLabel}</h1>
          <p className="state-subtitle">{subtitle}</p>
        </div>
        <div className="state-icon">
          {isDanger ? (
            <ShieldAlert size={32} strokeWidth={1.3} />
          ) : (
            <ShieldCheck size={32} strokeWidth={1.3} />
          )}
        </div>
      </div>
      <RiskIndicator risk={Math.round(risk)} />
      <div className="state-readout">
        <div>
          <Eye size={14} />
          <span>Monitoring</span>
          <strong>{watchdogActive ? "ACTIVE" : "IDLE"}</strong>
        </div>
        <div>
          <Activity size={14} />
          <span>Watchdog</span>
          <strong>{watchdogActive ? "RUNNING" : "STOPPED"}</strong>
        </div>
        <div>
          <Cpu size={14} />
          <span>ML engine</span>
          <strong>ONLINE</strong>
        </div>
        <div>
          <span className="readout-key">Model</span>
          <strong>RandomForest</strong>
        </div>
        <div>
          <span className="readout-key">Confidence</span>
          <strong>{confidence != null ? `${Number(confidence).toFixed(1)}%` : "—"}</strong>
        </div>
      </div>
    </section>
  );
}

