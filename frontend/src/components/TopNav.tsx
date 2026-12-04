import { Bell, ChevronDown, FolderOpen, Menu, Play, Settings2, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { getMonitoringState } from "../services/monitoringApi";
import { getLatestPrediction, getPredictionHistory } from "../services/predictionApi";
import { socketService } from "../services/socketService";
import DetectionModal from "./DetectionModal";

const links = [
  ["Overview", "/"],
  ["Monitor", "/monitor"],
  ["Detection", "/detection"],
  ["ML Engine", "/ml-engine"],
  ["History", "/history"],
];

export default function TopNav({ path, onNavigate, onDemo, onStopDemo, demoRunning, threatVisible }: any) {
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [statusDropdownOpen, setStatusDropdownOpen] = useState(false);
  const [detectionModalOpen, setDetectionModalOpen] = useState(false);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [monitorState, setMonitorState] = useState<any>(null);
  const [latestPred, setLatestPred] = useState<any>(null);
  const [readAlertIds, setReadAlertIds] = useState<string[]>(() => {
    try {
      const stored = localStorage.getItem("ransomguard_read_alerts");
      return stored ? JSON.parse(stored) : [];
    } catch {
      return [];
    }
  });

  const dropdownRef = useRef<HTMLDivElement>(null);
  const statusRef = useRef<HTMLDivElement>(null);

  const loadData = async () => {
    try {
      const [st, latest, histRes] = await Promise.all([
        getMonitoringState().catch(() => null),
        getLatestPrediction().catch(() => null),
        getPredictionHistory(10).catch(() => ({ history: [] })),
      ]);

      if (st && !st.error) {
        setMonitorState(st);
      }
      if (latest && !latest.error) {
        setLatestPred(latest);
      }

      const list: any[] = [];
      const seenIds = new Set<string>();

      if (latest?.alert?.performed || latest?.alert?.alert_id) {
        const alt = latest.alert;
        const aid = alt.alert_id || `pred-${latest.id}`;
        seenIds.add(aid);
        list.push({
          id: aid,
          title: alt.title || "No Immediate Ransomware Risk",
          severity: alt.severity || "INFO",
          risk_level: alt.risk_level || latest.risk_level || "LOW",
          recommended_action: alt.recommended_action || "RECORD",
          time: latest.created_at ? new Date(latest.created_at).toLocaleTimeString() : "Recent",
          decision: alt.decision || latest.decision || "NO_RANSOMWARE_DECISION",
        });
      }

      const histList = histRes?.history || [];
      for (const h of histList) {
        const alertId = h.alert_id || `hist-${h.id}`;
        if (!seenIds.has(alertId)) {
          seenIds.add(alertId);
          list.push({
            id: alertId,
            title: h.prediction === "SAFE" ? "No Immediate Ransomware Risk" : `Threat Alert: ${h.prediction}`,
            severity: h.alert_severity || (h.prediction === "SAFE" ? "INFO" : "ALERT"),
            risk_level: h.risk_level || (h.risk_score >= 70 ? "CRITICAL" : h.risk_score >= 40 ? "GUARDED" : "LOW"),
            recommended_action: h.recommended_action || "RECORD",
            time: h.detection_timestamp ? new Date(h.detection_timestamp).toLocaleTimeString() : "Past",
            decision: h.decision || "NO_RANSOMWARE_DECISION",
          });
        }
      }

      setAlerts(list.slice(0, 5));
    } catch (err) {
      console.warn("Failed loading navbar data:", err);
    }
  };

  useEffect(() => {
    loadData();
    const interval = window.setInterval(loadData, 5000);

    const unsub = socketService.subscribe((p: any) => {
      if (!p) return;
      if (p.type === "status_change") {
        setMonitorState((prev: any) => ({ ...prev, ...p }));
      }
      if (p.type === "prediction" || p.prediction) {
        setLatestPred((prev: any) => ({ ...prev, ...p }));
      }
      if (p.type === "threat_alert") {
        loadData();
      }
    });

    return () => {
      window.clearInterval(interval);
      unsub();
    };
  }, []);

  const markAllRead = () => {
    const allIds = alerts.map((a) => a.id);
    const merged = Array.from(new Set([...readAlertIds, ...allIds]));
    setReadAlertIds(merged);
    try {
      localStorage.setItem("ransomguard_read_alerts", JSON.stringify(merged));
    } catch {
      // ignore
    }
  };

  const handleToggleNotifications = () => {
    const nextOpen = !notificationsOpen;
    setNotificationsOpen(nextOpen);
    if (nextOpen) {
      setStatusDropdownOpen(false);
      markAllRead();
    }
  };

  const handleToggleStatus = () => {
    const nextOpen = !statusDropdownOpen;
    setStatusDropdownOpen(nextOpen);
    if (nextOpen) {
      setNotificationsOpen(false);
    }
  };

  // Close dropdowns on outside click or Escape
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setNotificationsOpen(false);
      }
      if (statusRef.current && !statusRef.current.contains(e.target as Node)) {
        setStatusDropdownOpen(false);
      }
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setNotificationsOpen(false);
        setStatusDropdownOpen(false);
      }
    };

    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleKeyDown);

    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, []);

  const unreadAlerts = alerts.filter((a) => !readAlertIds.includes(a.id));
  const unreadCount = unreadAlerts.length;

  // Authoritative status evaluation
  const isWatchdogActive = Boolean(monitorState?.active ?? monitorState?.status === "monitoring");
  const rawRisk = Number(latestPred?.risk_score ?? monitorState?.risk_score ?? 0);
  const rawClassification = String(latestPred?.classification ?? latestPred?.prediction ?? monitorState?.classification ?? "SAFE").toUpperCase();
  const rawRiskLevel = String(latestPred?.risk_level ?? monitorState?.risk_level ?? "LOW").toUpperCase();
  const monitoredDir = monitorState?.monitored_directory || "—";

  let statusLabel = "SYSTEM SECURE";
  let dotColor = "var(--safe)";
  let dotShadow = "0 0 0 3px rgba(112, 214, 160, 0.15)";
  let statusClass = "safe";

  if (!isWatchdogActive) {
    statusLabel = "MONITORING OFFLINE";
    dotColor = "#64748b";
    dotShadow = "0 0 0 3px rgba(100, 116, 139, 0.2)";
    statusClass = "offline";
  } else if (
    rawClassification.includes("RANSOMWARE") ||
    rawClassification.includes("CRITICAL") ||
    rawRiskLevel === "CRITICAL" ||
    rawRisk >= 70
  ) {
    statusLabel = "RANSOMWARE DETECTED";
    dotColor = "var(--red)";
    dotShadow = "0 0 0 3px rgba(242, 118, 118, 0.25)";
    statusClass = "threat";
  } else if (
    rawClassification.includes("HIGH") ||
    rawRiskLevel === "HIGH" ||
    (rawRisk >= 50 && rawRisk < 70)
  ) {
    statusLabel = "HIGH RISK";
    dotColor = "#f97316";
    dotShadow = "0 0 0 3px rgba(249, 115, 22, 0.25)";
    statusClass = "high";
  } else if (
    rawClassification.includes("SUSPICIOUS") ||
    rawClassification.includes("GUARDED") ||
    rawClassification.includes("WARNING") ||
    rawRiskLevel === "GUARDED" ||
    rawRiskLevel === "SUSPICIOUS" ||
    (rawRisk >= 25 && rawRisk < 50)
  ) {
    statusLabel = "SUSPICIOUS ACTIVITY";
    dotColor = "var(--amber)";
    dotShadow = "0 0 0 3px rgba(226, 174, 101, 0.25)";
    statusClass = "suspicious";
  } else {
    statusLabel = "SYSTEM SECURE";
    dotColor = "var(--safe)";
    dotShadow = "0 0 0 3px rgba(112, 214, 160, 0.15)";
    statusClass = "safe";
  }

  return (
    <header className="top-nav">
      <div
        className="brand-lockup"
        onClick={() => onNavigate("/")}
        role="button"
        tabIndex={0}
        onKeyDown={(event) => event.key === "Enter" && onNavigate("/")}
      >
        <img src="/assets/ransomguard-mark.png" alt="" className="brand-mark" />
        <div>
          <div className="brand-name">
            ARGUS <span>AI</span>
          </div>
          <div className="brand-live">
            <i style={{ background: isWatchdogActive ? "var(--safe)" : "#64748b" }} /> LIVE <em>•</em> OBSERVABILITY
          </div>
        </div>
      </div>

      <nav className="main-nav" aria-label="Primary navigation">
        {links.map(([label, href]) => (
          <button
            key={href}
            aria-current={path === href ? "page" : undefined}
            className={path === href ? "active" : ""}
            onClick={() => onNavigate(href)}
          >
            {label}
          </button>
        ))}
      </nav>

      <div className="nav-actions">
        {/* Dynamic System Status Indicator & Dropdown */}
        <div className="notification-wrap" ref={statusRef}>
          <button
            className={`system-status ${statusDropdownOpen ? "active" : ""}`}
            onClick={handleToggleStatus}
            style={{
              cursor: "pointer",
              display: "flex",
              alignItems: "center",
              gap: "6px",
              padding: "0 10px",
              height: "31px",
              background: "#10151c",
              border: "1px solid #26313d",
              color: statusClass === "offline" ? "#94a3b8" : statusClass === "threat" ? "var(--red)" : statusClass === "high" ? "#f97316" : statusClass === "suspicious" ? "var(--amber)" : "#9ba8b7",
            }}
            title="Click to view live system monitoring status"
          >
            <i
              style={{
                display: "inline-block",
                width: "6px",
                height: "6px",
                borderRadius: "50%",
                background: dotColor,
                boxShadow: dotShadow,
                flexShrink: 0,
              }}
            />
            <span style={{ fontWeight: 500, letterSpacing: "0.04em" }}>{statusLabel}</span>
            <ChevronDown size={14} style={{ opacity: 0.7, transform: statusDropdownOpen ? "rotate(180deg)" : "none", transition: "transform 0.2s" }} />
          </button>

          {statusDropdownOpen && (
            <div
              className="notification-dropdown"
              style={{
                width: "280px",
                right: 0,
              }}
            >
              <div className="notification-header" style={{ padding: "10px 14px" }}>
                <strong>LIVE SYSTEM STATUS</strong>
                <span style={{ fontSize: "8px", color: isWatchdogActive ? "var(--safe)" : "#64748b" }}>
                  {isWatchdogActive ? "WATCHDOG RUNNING" : "OFFLINE"}
                </span>
              </div>

              <div style={{ padding: "14px", display: "grid", gap: "10px", fontSize: "11px", fontFamily: '"IBM Plex Mono", monospace' }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ color: "#7c8b9c" }}>Watchdog:</span>
                  <strong style={{ color: isWatchdogActive ? "var(--safe)" : "#64748b" }}>
                    {isWatchdogActive ? "RUNNING" : "STOPPED"}
                  </strong>
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ color: "#7c8b9c" }}>Classification:</span>
                  <strong style={{ color: dotColor }}>
                    {rawClassification}
                  </strong>
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ color: "#7c8b9c" }}>Risk score:</span>
                  <strong style={{ color: rawRisk >= 70 ? "var(--red)" : rawRisk >= 40 ? "var(--amber)" : "var(--safe)" }}>
                    {Math.round(rawRisk)}/100 ({rawRiskLevel})
                  </strong>
                </div>

                <div style={{ borderTop: "1px solid rgba(255, 255, 255, 0.08)", paddingTop: "8px", display: "grid", gap: "4px" }}>
                  <span style={{ color: "#7c8b9c", fontSize: "9px" }}>Protected directory:</span>
                  <div
                    style={{
                      color: "#60a5fa",
                      fontSize: "10px",
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                      display: "flex",
                      alignItems: "center",
                      gap: "4px",
                    }}
                    title={monitoredDir}
                  >
                    <FolderOpen size={12} style={{ flexShrink: 0 }} />
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{monitoredDir}</span>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Notifications Dropdown */}
        <div className="notification-wrap" ref={dropdownRef}>
          <button
            className={`icon-button ${notificationsOpen ? "active" : ""}`}
            aria-label="Notifications"
            aria-expanded={notificationsOpen}
            onClick={handleToggleNotifications}
            title="Security Alert Notifications"
          >
            <Bell size={17} />
            {unreadCount > 0 && <b>{unreadCount}</b>}
          </button>

          {notificationsOpen && (
            <div className="notification-dropdown">
              <div className="notification-header">
                <strong>SECURITY ALERTS</strong>
                <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                  <span>{alerts.length} ALERTS</span>
                  {unreadCount > 0 && (
                    <button
                      onClick={markAllRead}
                      style={{
                        background: "none",
                        border: "0",
                        color: "var(--blue)",
                        cursor: "pointer",
                        fontSize: "8px",
                      }}
                    >
                      MARK READ
                    </button>
                  )}
                </div>
              </div>

              <div className="notification-list">
                {alerts.length === 0 ? (
                  <div className="notification-empty">No recent security alerts.</div>
                ) : (
                  alerts.map((item) => {
                    const sev = String(item.severity || "INFO").toLowerCase();
                    const badgeClass =
                      sev === "critical"
                        ? "critical"
                        : sev === "alert" || sev === "high"
                        ? "high"
                        : sev === "warning"
                        ? "warning"
                        : "info";

                    return (
                      <div
                        className="notification-item"
                        key={item.id}
                        onClick={() => {
                          setNotificationsOpen(false);
                          onNavigate("/detection");
                        }}
                      >
                        <div className="notification-top">
                          <span className={`notification-badge ${badgeClass}`}>
                            {item.severity}
                          </span>
                          <span className="notification-time">{item.time}</span>
                        </div>
                        <div className="notification-title">{item.title}</div>
                        <div className="notification-meta">
                          <span>{item.risk_level} RISK</span>
                          <span>ACTION: {item.recommended_action}</span>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}
        </div>

        <button
          className="icon-button"
          aria-label="Settings"
          onClick={() => onNavigate("/settings")}
        >
          <Settings2 size={17} />
        </button>

        <button className="mobile-menu" aria-label="Open navigation">
          <Menu size={19} />
        </button>
      </div>

      <button
        className="demo-button"
        onClick={() => setDetectionModalOpen(true)}
        title="Choose a target for on-demand folder check or single-file static inspection"
      >
        <Play size={13} fill="currentColor" />
        Run detection
      </button>

      <DetectionModal
        isOpen={detectionModalOpen}
        onClose={() => setDetectionModalOpen(false)}
        onNavigate={onNavigate}
      />
    </header>
  );
}



