import { AlertCircle, AlertTriangle, ArrowRight, CheckCircle, Download, FolderOpen, Gauge, ScanSearch, ShieldCheck } from "lucide-react";
import { useState, useEffect } from "react";
import DetectionTimeline from "../components/DetectionTimeline";
import SignalRail from "../components/SignalRail";
import { getLatestPrediction, getPredictionDetail } from "../services/predictionApi";
import { downloadReportPdf } from "../services/reportApi";

export function deriveIncidentStatus(data: any): "RANSOMWARE DETECTED" | "SUSPICIOUS ACTIVITY" | "SYSTEM SECURE" {
  if (!data) return "SYSTEM SECURE";
  const cls = String(data.prediction || data.classification || data.threat_classification || "").toUpperCase();
  const risk = Number(data.risk_score || 0);
  const level = String(data.risk_level || data.alert?.risk_level || (risk >= 70 ? "CRITICAL" : risk >= 40 ? "GUARDED" : "LOW")).toUpperCase();
  const severity = String(data.alert?.severity || data.alert_severity || "").toUpperCase();
  const action = String(data.alert?.recommended_action || data.recommended_action || "").toUpperCase();
  const decision = String(data.decision || data.alert?.decision || "").toUpperCase();

  if (cls === "RANSOMWARE" || cls === "THREAT" || decision === "CONTAIN_AND_ALERT" || (decision.includes("RANSOM") && !decision.startsWith("NO_"))) {
    return "RANSOMWARE DETECTED";
  }

  if (
    ["GUARDED", "HIGH", "CRITICAL", "SUSPICIOUS", "ELEVATED", "MEDIUM"].includes(level) ||
    ["WARNING", "ALERT", "CRITICAL", "HIGH"].includes(severity) ||
    ["MONITOR", "ESCALATE", "ISOLATE", "INVESTIGATE"].includes(action) ||
    risk >= 25.0
  ) {
    return "SUSPICIOUS ACTIVITY";
  }

  return "SYSTEM SECURE";
}

export default function Detection() {
  const [d, setD] = useState<any>(null);

  useEffect(() => {
    (async () => {
      const p = await getLatestPrediction();
      if (p?.id) setD(await getPredictionDetail(p.id));
      else setD(p);
    })();
  }, []);

  const cls = d?.prediction || d?.classification || "SAFE";
  const risk = Number(d?.risk_score || 0);
  const prob = d?.ransomware_probability;
  const level = d?.risk_level || (risk >= 70 ? "CRITICAL" : risk >= 40 ? "GUARDED" : "LOW");
  const stage = risk >= 70 ? 3 : risk >= 40 ? 2 : risk >= 20 ? 1 : 0;
  const alert = d?.alert || {};
  const features = d?.layer2?.features || {};

  const incidentStatus = deriveIncidentStatus(d);
  const isSafe = incidentStatus === "SYSTEM SECURE";
  const isGuarded = incidentStatus === "SUSPICIOUS ACTIVITY" && level === "GUARDED";
  const isHigh = incidentStatus === "SUSPICIOUS ACTIVITY" && level === "HIGH";
  const isCritical = incidentStatus === "RANSOMWARE DETECTED" || level === "CRITICAL";

  const stateClass = isSafe
    ? "state-safe"
    : isGuarded
    ? "state-guarded"
    : isHigh
    ? "state-high"
    : "state-critical";

  const items = [
    ["Rapid modification", features.modifications_per_second ?? "0", "MODIFICATIONS / SEC"],
    ["Rapid rename", features.renames_per_second ?? "0", "RENAMES / SEC"],
    ["Maximum entropy", features.maximum_entropy ?? "0", "MAX ENTROPY"],
    ["Destructive activity", features.destructive_activity_ratio ?? "0", "DESTRUCTIVE RATIO"],
  ];

  const alertSeverity = String(alert?.severity || d?.alert_severity || (isSafe ? "INFO" : "WARNING")).toUpperCase();
  const alertClass =
    alertSeverity === "CRITICAL"
      ? "alert-critical"
      : alertSeverity === "ALERT" || alertSeverity === "HIGH"
      ? "alert-high"
      : alertSeverity === "WARNING"
      ? "alert-warning"
      : "alert-info";

  const preciseRiskStr = typeof d?.risk_score === "number"
    ? ((d.risk_score * 10) % 10 !== 0 ? d.risk_score.toFixed(1) : Math.round(d.risk_score).toString())
    : Math.round(risk).toString();

  const probStr = prob == null
    ? "—"
    : `${(Number(prob) <= 1.0 ? Number(prob) * 100 : Number(prob)).toFixed(1)}%`;

  const confStr = d?.confidence == null
    ? "—"
    : `${(Number(d.confidence) <= 1.0 ? Number(d.confidence) * 100 : Number(d.confidence)).toFixed(1)}%`;

  return (
    <div className="page-wrap detection-page instrument-canvas">
      <SignalRail active={stage} labels={["OBSERVE", "ELEVATE", "SUSPECT", "CRITICAL"]} />

      <div className="page-intro">
        <div>
          <span className="page-index">04 / DETECTION</span>
          <h2>Threat investigation</h2>
          <p>Live threat prediction, behavioral risk analysis, and security alert evidence.</p>
        </div>
        <span className="live-badge">LIVE PIPELINE</span>
      </div>

      <div className="investigation-layout">
        <section className={`case-file ${stateClass}`}>
          <div className="case-file-header">
            <span>INCIDENT / {d?.id ? `RG-${d.id}` : "—"}</span>
            <span>{isSafe ? "SYSTEM PROTECTED CASE" : "SECURITY INCIDENT CASE"}</span>
          </div>

          <div className={`case-title ${stateClass}`}>
            {isSafe ? (
              <ShieldCheck size={28} />
            ) : incidentStatus === "SUSPICIOUS ACTIVITY" ? (
              <AlertCircle size={28} />
            ) : (
              <AlertTriangle size={28} />
            )}
            <div>
              <span>Incident status</span>
              <h1>{incidentStatus}</h1>
            </div>
          </div>

          <div className="case-facts" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))", gap: "16px 12px" }}>
            <div style={{ minWidth: 0 }}>
              <span>ML Classification</span>
              <strong className={cls === "RANSOMWARE" ? "threat" : "safe"}>{cls}</strong>
            </div>
            <div style={{ minWidth: 0 }}>
              <span>ML probability</span>
              <strong>{probStr}</strong>
            </div>
            <div style={{ minWidth: 0 }}>
              <span>Confidence</span>
              <strong>{confStr}</strong>
            </div>
            <div style={{ minWidth: 0 }}>
              <span>Risk</span>
              <strong className={isSafe ? "safe" : isGuarded ? "suspicious" : "threat"}>
                {level} ({preciseRiskStr}/100)
              </strong>
            </div>
            <div style={{ minWidth: 0, gridColumn: "span 1" }}>
              <span>Decision</span>
              <strong style={{ wordBreak: "break-word", overflowWrap: "anywhere", lineHeight: "1.25" }}>
                {d?.decision || (isSafe ? "NO_RANSOMWARE_DECISION" : "RANSOMWARE_SUSPECTED")}
              </strong>
            </div>
            <div style={{ minWidth: 0 }}>
              <span>Alert severity</span>
              <strong className={alertSeverity === "CRITICAL" ? "threat" : alertSeverity === "WARNING" ? "suspicious" : "safe"}>
                {alertSeverity}
              </strong>
            </div>
            <div style={{ minWidth: 0 }}>
              <span>Threshold</span>
              <strong>{d?.threshold != null ? Number(d.threshold).toFixed(2) : "0.69"}</strong>
            </div>
          </div>

          <div className="evidence-block">
            <div className="section-kicker">
              <ScanSearch size={14} /> Behavioral evidence
            </div>
            {items.map(([name, val, label], i) => (
              <div className="evidence-row" key={String(name)}>
                <span>0{i + 1}</span>
                <strong>{name as string}</strong>
                <ArrowRight size={14} />
                <span className={Number(val) > 0 ? (isSafe ? "safe" : "threat") : "suspicious"}>
                  {label}: {val == null ? "—" : String(val)}
                </span>
              </div>
            ))}
          </div>

          <div className="affected-path">
            <FolderOpen size={15} />
            <span>Affected path</span>
            <code>{d?.affected_path || d?.directory || d?.file_path || "—"}</code>
          </div>

          {(d?.affected_file || d?.file_name) && (
            <div style={{ marginTop: 10, color: "#aaa", fontSize: "11px", fontFamily: '"IBM Plex Mono", monospace' }}>
              File: <strong>{d.affected_file || d.file_name}</strong>
            </div>
          )}

          {/* LATEST SECURITY ALERT SECTION */}
          {alert?.performed || alert?.alert_id || alert?.severity ? (
            <div className={`alert-panel-box ${alertClass}`}>
              <div className="section-kicker" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span>LATEST SECURITY ALERT</span>
                <span style={{ fontSize: "8px", opacity: 0.85 }}>ID: {alert.alert_id || "ALERT-LATEST"}</span>
              </div>
              <h3 style={{ margin: "8px 0 4px", fontSize: "16px", fontWeight: 500 }}>
                {alert.title || (isSafe ? "No Immediate Ransomware Risk" : "Suspicious Behavioral Sequence Detected")}
              </h3>
              <p style={{ margin: "4px 0 10px", color: "#b6c3d1", fontSize: "12px", lineHeight: "1.5" }}>
                {alert.message || (isSafe ? "Current telemetry indicates low ransomware risk. No immediate containment action is required." : "Abnormal filesystem activity observed. Recommend continuous monitoring.")}
              </p>

              <div className="alert-facts">
                <div>
                  <span>Severity</span>
                  <strong className={isSafe ? "safe" : isGuarded ? "suspicious" : "threat"}>
                    {alert.severity || alertSeverity}
                  </strong>
                </div>
                <div>
                  <span>Risk level</span>
                  <strong>{alert.risk_level || level}</strong>
                </div>
                <div>
                  <span>Decision</span>
                  <strong>{alert.decision || d?.decision || (isSafe ? "NO_RANSOMWARE_DECISION" : "RECORD")}</strong>
                </div>
                <div>
                  <span>Recommended action</span>
                  <strong className={isSafe ? "safe" : "threat"}>
                    {alert.recommended_action || d?.recommended_action || "MONITOR"}
                  </strong>
                </div>
              </div>

              {Array.isArray(alert?.response?.recommended_actions) && alert.response.recommended_actions.length > 0 && (
                <div className="alert-actions-list">
                  <span style={{ color: "#8a98a8", fontSize: "8px", textTransform: "uppercase", letterSpacing: "0.06em" }}>
                    Recommended action steps:
                  </span>
                  <ul>
                    {alert.response.recommended_actions.map((act: string, idx: number) => (
                      <li key={idx}>{act}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ) : (
            <div className="alert-panel-box alert-none" style={{ marginTop: 20 }}>
              <div className="section-kicker">LATEST SECURITY ALERT</div>
              <p style={{ margin: "6px 0 0", color: "#7e8d9d", fontSize: "11px" }}>
                No security alert generated for the latest detection.
              </p>
            </div>
          )}

          {(d?.triage || d?.rulebook) && (
            <div className="alert-panel-box" style={{ marginTop: 16, borderColor: "rgba(56, 189, 248, 0.35)" }}>
              <div className="section-kicker">STAGE 2 &amp; 3 — THREAT IDENTIFICATION &amp; AUTOMATED RESPONSE</div>
              {d?.triage && (
                <div style={{ marginTop: 8, marginBottom: 10 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong style={{ color: "#38bdf8", fontSize: "13px" }}>
                      Type: {d.triage.display_name}
                    </strong>
                    <span style={{ color: "#8a98a8", fontSize: "11px" }}>
                      Confidence: {(d.triage.confidence * 100).toFixed(0)}%
                    </span>
                  </div>
                  {Array.isArray(d.triage.matched_indicators) && d.triage.matched_indicators.length > 0 && (
                    <div style={{ marginTop: 4, color: "#9fb0c2", fontSize: "11px" }}>
                      Clues: {d.triage.matched_indicators.join(" • ")}
                    </div>
                  )}
                </div>
              )}

              {d?.rulebook && (
                <div style={{ marginTop: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 6 }}>
                    <span style={{ color: "#cbd5e1", fontSize: "11px", fontWeight: 600 }}>
                      Automated Rulebook ({d.rulebook.status})
                    </span>
                    <span style={{ color: "#4ade80", fontSize: "10px" }}>AUTO-EXECUTED</span>
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {d.rulebook.steps.map((step: any) => (
                      <div
                        key={step.step_id}
                        style={{
                          padding: "6px 8px",
                          background: "rgba(15, 23, 42, 0.55)",
                          borderRadius: 6,
                          border: "1px solid rgba(148, 163, 184, 0.15)",
                          fontSize: "11px",
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between" }}>
                          <strong style={{ color: "#e2e8f0" }}>
                            [{step.phase}] {step.title}
                          </strong>
                          <span style={{ color: step.status === "COMPLETED" ? "#4ade80" : "#fbbf24" }}>
                            {step.status}
                          </span>
                        </div>
                        <div style={{ color: "#94a3b8", marginTop: 2 }}>{step.action}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          <div style={{ marginTop: 16 }}>
            <button
              className="text-link"
              disabled={!d?.id}
              onClick={() => d?.id && downloadReportPdf(d.id)}
            >
              <Download size={14} /> Export Investigation PDF Report
            </button>
          </div>
        </section>

        <aside className="investigation-side">
          <div className={`side-readout ${stateClass}`}>
            <Gauge size={16} />
            <span>Risk score</span>
            <strong>{preciseRiskStr}</strong>
            <small>{level}</small>
          </div>

          <div className="side-readout">
            <span>Model</span>
            <strong>{d?.model_name || "RandomForestClassifier"}</strong>
            <small>v{d?.model_version || "1.0.0"}</small>
          </div>

          <div className="side-readout">
            <span>Threshold</span>
            <strong>{d?.threshold ?? 0.69}</strong>
            <small>{d?.feature_count ?? 33} runtime features</small>
          </div>

          <div className="side-readout">
            <span>Alert severity</span>
            <strong>{alertSeverity}</strong>
            <small>{alert?.alert_id || "No alert"}</small>
          </div>
        </aside>
      </div>

      <DetectionTimeline stage={stage} />
    </div>
  );
}
