// Instrument Panel Editorial: history is an expandable incident ledger displaying detection timestamp, file name, event type, prediction, confidence, risk level, model name, model version with clear state-led colors.
import { ChevronDown, ChevronRight, Download, FolderOpen, ShieldAlert } from "lucide-react";
import { useState, useEffect, useMemo } from "react";
import SignalRail from "../components/SignalRail";
import { getReports, getIncidentReport, downloadReportPdf } from "../services/reportApi";
import { formatEventTime } from "../services/monitoringApi";

type StateCategory = "safe" | "suspicious" | "high" | "threat";

interface StateVisuals {
  category: StateCategory;
  color: string;
  borderColor: string;
  bgColor: string;
  badgeBg: string;
  badgeBorder: string;
  badgeText: string;
  markerClass: string;
  stateClass: string;
  displayLabel: string;
}

function resolveStateVisuals(incident: any): StateVisuals {
  const status = String(incident.incident_status || incident.status || "").toUpperCase();
  const pred = String(incident.prediction || incident.classification || "").toUpperCase();
  const riskLevel = String(incident.risk_level || incident.alert?.risk_level || "").toUpperCase();
  const riskScore = Number(incident.risk_score) || 0;
  const severity = String(incident.alert_severity || incident.alert?.severity || "").toUpperCase();
  const action = String(incident.recommended_action || incident.alert?.recommended_action || "").toUpperCase();

  // Tier 4: CRITICAL / RANSOMWARE / RANSOMWARE_LIKE (red)
  if (
    status.includes("RANSOM") ||
    pred.includes("RANSOM") ||
    status.includes("CRITICAL") ||
    riskLevel === "CRITICAL" ||
    riskScore >= 70
  ) {
    return {
      category: "threat",
      color: "var(--red)",
      borderColor: "rgba(242, 118, 118, 0.45)",
      bgColor: "rgba(242, 118, 118, 0.05)",
      badgeBg: "rgba(242, 118, 118, 0.15)",
      badgeBorder: "rgba(242, 118, 118, 0.35)",
      badgeText: "var(--red)",
      markerClass: "threat",
      stateClass: "state-critical",
      displayLabel: status.includes("RANSOM") ? "RANSOMWARE DETECTED" : "CRITICAL THREAT",
    };
  }

  // Tier 2/3: SUSPICIOUS / GUARDED / WARNING / HIGH (amber / orange)
  if (
    status.includes("SUSPICIOUS") ||
    pred.includes("SUSPICIOUS") ||
    pred.includes("GUARDED") ||
    pred.includes("WARNING") ||
    riskLevel === "GUARDED" ||
    riskLevel === "HIGH" ||
    riskLevel === "SUSPICIOUS" ||
    severity === "WARNING" ||
    severity === "ALERT" ||
    severity === "HIGH" ||
    action === "MONITOR" ||
    action === "ESCALATE" ||
    riskScore >= 25
  ) {
    const isOrange = riskLevel === "HIGH" || severity === "HIGH" || (riskScore >= 50 && riskScore < 70);
    return {
      category: isOrange ? "high" : "suspicious",
      color: isOrange ? "#f97316" : "var(--amber)",
      borderColor: isOrange ? "rgba(249, 115, 22, 0.45)" : "rgba(226, 174, 101, 0.45)",
      bgColor: isOrange ? "rgba(249, 115, 22, 0.05)" : "rgba(226, 174, 101, 0.05)",
      badgeBg: isOrange ? "rgba(249, 115, 22, 0.15)" : "rgba(226, 174, 101, 0.15)",
      badgeBorder: isOrange ? "rgba(249, 115, 22, 0.35)" : "rgba(226, 174, 101, 0.35)",
      badgeText: isOrange ? "#f97316" : "var(--amber)",
      markerClass: isOrange ? "high" : "suspicious",
      stateClass: isOrange ? "state-high" : "state-guarded",
      displayLabel: "SUSPICIOUS ACTIVITY",
    };
  }

  // Tier 1: SAFE / BENIGN / LOW / SYSTEM SECURE (green)
  return {
    category: "safe",
    color: "var(--safe)",
    borderColor: "rgba(112, 214, 160, 0.4)",
    bgColor: "rgba(112, 214, 160, 0.04)",
    badgeBg: "rgba(112, 214, 160, 0.12)",
    badgeBorder: "rgba(112, 214, 160, 0.3)",
    badgeText: "var(--safe)",
    markerClass: "safe",
    stateClass: "state-safe",
    displayLabel: "SYSTEM SECURE",
  };
}

function isSimulationRecord(incident: any): boolean {
  const modelName = String(incident.model_name || "").toUpperCase();
  const modelVer = String(incident.model_version || "").toUpperCase();
  const source = String(incident.source || "").toLowerCase();
  return (
    Boolean(incident.demo) ||
    source === "demo" ||
    source === "demo-fallback" ||
    modelName.includes("DEMO") ||
    modelName.includes("SIMUL") ||
    modelVer.includes("DEMO") ||
    modelVer.includes("SIMUL")
  );
}

export default function History() {
  const [expanded, setExpanded] = useState<string>("");
  const [reports, setReports] = useState<any[]>([]);
  const [reportDetails, setReportDetails] = useState<Record<string, any>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [isDemoSource, setIsDemoSource] = useState(false);
  const [filter, setFilter] = useState<string>("ALL");

  const fetchReportsList = async () => {
    setLoading(true);
    setError(false);
    try {
      const res = await getReports();
      const list = res.reports || [];
      setReports(list);
      if (list.length > 0) {
        setExpanded(list[0].id);
        fetchDetail(list[0].id);
      }
      setIsDemoSource(Boolean(res.demo));
      if (res.error) {
        setError(true);
      }
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  };

  const fetchDetail = async (id: string) => {
    if (reportDetails[id]) return;
    try {
      const detailRes = await getIncidentReport(id);
      setReportDetails((prev) => ({ ...prev, [id]: detailRes }));
    } catch {
      // Graceful fallback
    }
  };

  useEffect(() => {
    fetchReportsList();
  }, []);

  const handleToggle = (id: string) => {
    if (expanded === id) {
      setExpanded("");
    } else {
      setExpanded(id);
      fetchDetail(id);
    }
  };

  const filteredReports = useMemo(() => {
    if (filter === "ALL") return reports;
    return reports.filter((incident) => {
      const v = resolveStateVisuals(incident);
      if (filter === "SAFE") return v.category === "safe";
      if (filter === "SUSPICIOUS") return v.category === "suspicious";
      if (filter === "HIGH RISK") return v.category === "high";
      if (filter === "RANSOMWARE") return v.category === "threat";
      return true;
    });
  }, [reports, filter]);

  return (
    <div className="page-wrap history-page instrument-canvas">
      <SignalRail active={2} labels={["INDEX", "TRACE", "EVIDENCE", "REPORT"]} />
      
      <div className="page-intro">
        <div>
          <span className="page-index">05 / HISTORY</span>
          <h2>Incident archive</h2>
          <p>Expandable behavior histories preserve detection timestamp, file name, event type, ML prediction, confidence, risk level, model name, and version.</p>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          {isDemoSource && (
            <span style={{ background: "rgba(59, 130, 246, 0.2)", color: "#60a5fa", padding: "2px 6px", borderRadius: "4px", fontSize: "11px", fontWeight: "bold" }}>
              DEMO
            </span>
          )}
          {error && (
            <span style={{ background: "rgba(239, 68, 68, 0.2)", color: "#f87171", padding: "2px 6px", borderRadius: "4px", fontSize: "11px" }}>
              BACKEND OFFLINE
            </span>
          )}
          <span className="archive-count">{reports.length} incidents indexed</span>
        </div>
      </div>

      {/* Filter Tabs */}
      <div className="stream-filters" style={{ margin: "0 0 20px 29px" }}>
        {["ALL", "SAFE", "SUSPICIOUS", "HIGH RISK", "RANSOMWARE"].map((item) => (
          <button
            key={item}
            className={filter === item ? "active" : ""}
            onClick={() => setFilter(item)}
          >
            {item}
          </button>
        ))}
      </div>

      <div className="history-rail">
        {loading ? (
          <div style={{ color: "#aaa", padding: "20px" }}>Loading incident reports...</div>
        ) : error && reports.length === 0 ? (
          <div style={{ color: "#f87171", padding: "20px" }}>
            Failed to connect to backend server.{" "}
            <button
              onClick={fetchReportsList}
              style={{
                background: "transparent",
                border: "1px solid #f87171",
                color: "#f87171",
                padding: "2px 8px",
                borderRadius: "4px",
                cursor: "pointer",
              }}
            >
              Retry
            </button>
          </div>
        ) : filteredReports.length === 0 ? (
          <div style={{ color: "#64748b", padding: "24px", fontFamily: '"IBM Plex Mono", monospace', fontSize: "12px" }}>
            No incident records match the selected filter.
          </div>
        ) : (
          filteredReports.map((incident) => {
            const open = expanded === incident.id;
            const detail = reportDetails[incident.id] || {};
            const isSim = isSimulationRecord(incident);
            const visuals = resolveStateVisuals(incident);
            const formattedTime = formatEventTime(incident.when || incident.timestamp);

            return (
              <section
                className={`incident ${open ? `open ${visuals.stateClass}` : ""}`}
                key={incident.id}
                style={{
                  transition: "background 0.2s ease, border-color 0.2s ease",
                  background: open ? visuals.bgColor : "transparent",
                }}
              >
                <button
                  className="incident-header"
                  onClick={() => handleToggle(incident.id)}
                  style={{
                    display: "grid",
                    gridTemplateColumns: "minmax(35px, 45px) 38px minmax(180px, 1fr) auto minmax(140px, auto) 18px",
                    gap: "14px",
                    alignItems: "center",
                  }}
                >
                  <span className="incident-index">
                    {incident.id}
                    {(incident.ransomware_type || detail?.threat_classification?.ransomware_type) && (
                      <span
                        style={{
                          marginLeft: "8px",
                          padding: "1px 6px",
                          fontSize: "10px",
                          background: "rgba(242, 118, 118, 0.15)",
                          border: "1px solid rgba(242, 118, 118, 0.45)",
                          color: "var(--red)",
                        }}
                      >
                        {incident.ransomware_type || detail?.threat_classification?.ransomware_type}
                      </span>
                    )}
                  </span>
                  
                  {/* Left Icon with State Color */}
                  <span
                    className={`incident-marker ${visuals.markerClass}`}
                    style={{
                      borderColor: visuals.borderColor,
                      color: visuals.color,
                    }}
                  >
                    <ShieldAlert size={16} />
                  </span>

                  {/* Incident Title & Localized Timestamp */}
                  <div className="incident-copy" style={{ minWidth: 0, overflow: "hidden" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                      <strong style={{ color: visuals.color }}>
                        {incident.title || `Detection: ${visuals.displayLabel}`}
                      </strong>
                      {isSim && (
                        <span
                          style={{
                            fontSize: "9px",
                            fontFamily: '"IBM Plex Mono", monospace',
                            padding: "1px 5px",
                            borderRadius: "2px",
                            background: "rgba(111, 168, 255, 0.15)",
                            color: "var(--blue)",
                            border: "1px solid rgba(111, 168, 255, 0.35)",
                            fontWeight: 600,
                            letterSpacing: "0.04em",
                          }}
                        >
                          SIMULATION
                        </span>
                      )}
                    </div>
                    <span style={{ fontSize: "10px", color: "#64748b" }}>
                      Time: {formattedTime !== "—" ? formattedTime : incident.when || "—"}
                    </span>
                  </div>

                  {/* Classification Badge */}
                  <span
                    className={`incident-tone ${visuals.markerClass}`}
                    style={{
                      padding: "3px 8px",
                      borderRadius: "2px",
                      background: visuals.badgeBg,
                      border: `1px solid ${visuals.badgeBorder}`,
                      color: visuals.badgeText,
                      fontWeight: 600,
                      letterSpacing: "0.04em",
                      textTransform: "uppercase",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {visuals.displayLabel}
                  </span>

                  {/* Risk & Summary */}
                  <span className="incident-summary" style={{ display: "flex", gap: "6px", alignItems: "center", whiteSpace: "nowrap" }}>
                    <span>{incident.event_type || "MODIFY"}</span>
                    <span>·</span>
                    <b>{incident.confidence}% conf</b>
                    <span>·</span>
                    <span style={{ color: visuals.color, fontWeight: 500 }}>
                      {incident.risk_level || "LOW"}
                    </span>
                  </span>

                  {open ? <ChevronDown size={17} color={visuals.color} /> : <ChevronRight size={17} />}
                </button>

                {open && (
                  <div
                    className="incident-details"
                    style={{
                      borderLeft: `2px solid ${visuals.color}`,
                    }}
                  >
                    <div className="detail-grid">
                      <div>
                        <span>Detection timestamp</span>
                        <strong>{formattedTime !== "—" ? `${formattedTime} (${incident.when})` : incident.when || "—"}</strong>
                      </div>
                      <div>
                        <span>File name</span>
                        <strong>{incident.file_name || detail.file_name || "—"}</strong>
                      </div>
                      <div>
                        <span>Event type</span>
                        <strong>{incident.event_type || detail.event_type || "MODIFY"}</strong>
                      </div>
                      <div>
                        <span>ML Prediction</span>
                        <strong style={{ color: visuals.color }}>
                          {incident.prediction || visuals.displayLabel}
                        </strong>
                      </div>
                      <div>
                        <span>Confidence score</span>
                        <strong>{incident.confidence}%</strong>
                      </div>
                      <div>
                        <span>Risk level</span>
                        <strong style={{ color: visuals.color }}>
                          {incident.risk_level || (incident.risk_score > 70 ? "CRITICAL" : "LOW")} ({incident.risk_score ?? 0}/100)
                        </strong>
                      </div>
                      <div>
                        <span>Model name</span>
                        <strong>
                          {incident.model_name || "RandomForestClassifier"} {isSim ? "(SIMULATION)" : ""}
                        </strong>
                      </div>
                      <div>
                        <span>Model version</span>
                        <strong>{incident.model_version || "v1.0.0"}</strong>
                      </div>
                    </div>

                    <div style={{ marginTop: "14px" }}>
                      <span style={{ fontSize: "11px", color: "#64748b" }}>Affected file path: </span>
                      <strong style={{ fontFamily: '"IBM Plex Mono", monospace', fontSize: "12px", color: "#60a5fa" }}>
                        <FolderOpen size={13} style={{ display: "inline", verticalAlign: "middle", marginRight: 4 }} />
                        {incident.file_path || incident.directory || detail.file_path || "—"}
                      </strong>
                    </div>

                    <div className="detail-timeline">
                      <span>START</span>
                      <i />
                      <span>modification burst</span>
                      <i />
                      <span>renames</span>
                      <i className="amber" />
                      <span>completion</span>
                      <i className={visuals.category === "threat" ? "red" : visuals.category === "high" ? "amber" : "safe"} />
                    </div>

                    <div style={{ display: "flex", gap: "12px", marginTop: "14px" }}>
                      <button className="text-link" onClick={() => downloadReportPdf(incident.id)}>
                        <Download size={14} /> Download PDF Report
                      </button>
                    </div>
                  </div>
                )}
              </section>
            );
          })
        )}
      </div>
    </div>
  );
}

