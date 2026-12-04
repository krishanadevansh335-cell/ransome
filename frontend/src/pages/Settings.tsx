// Instrument Panel Editorial: settings remain quiet and operational, supporting monitoring status, directories, sensitivity, notification preferences, and safe non-destructive response policies.
import { Bell, Database, FolderOpen, FolderSync, KeyRound, MonitorCog, Save, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { useState, useEffect } from "react";
import { toast } from "sonner";
import { getSettings, updateSettings, startMonitoring, stopMonitoring, getMonitoringState, testDesktopNotification } from "../services/monitoringApi";
import { updateProtectedDirectory, browseLocalDirectory } from "../services/detectionApi";

export default function Settings() {
  const [monitoringEnabled, setMonitoringEnabled] = useState(false);
  const [directory, setDirectory] = useState("");
  const [currentDirectory, setCurrentDirectory] = useState("");
  const [previousDirectory, setPreviousDirectory] = useState("");
  const [sensitivity, setSensitivity] = useState("BALANCED");
  const [notifications, setNotifications] = useState("ALL");
  const [loading, setLoading] = useState(true);
  const [updatingDir, setUpdatingDir] = useState(false);
  const [browsing, setBrowsing] = useState(false);
  const [dirError, setDirError] = useState("");
  const [dirSuccess, setDirSuccess] = useState("");


  const loadSettings = async () => {
    setLoading(true);
    try {
      const [settingsData, stateData] = await Promise.all([
        getSettings(),
        getMonitoringState(),
      ]);

      const activeDir = stateData?.monitored_directory || (settingsData?.monitored_directories?.[0]) || "";
      const isRunning = Boolean(stateData?.active ?? settingsData?.monitoring_enabled);

      setMonitoringEnabled(isRunning);
      setDirectory(activeDir);
      setCurrentDirectory(activeDir);
      setSensitivity(settingsData.detection_sensitivity || "BALANCED");
      setNotifications(settingsData.notification_preference || "ALL");
    } catch (err) {
      toast.error("Failed loading settings from backend server.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSettings();
  }, []);

  const handleSaveSettings = async () => {
    try {
      const res = await updateSettings({
        monitoring_enabled: monitoringEnabled,
        monitored_directories: [directory],
        detection_sensitivity: sensitivity,
        notification_preference: notifications,
        response_mode: "DETECT_ALERT_LOG_REPORT"
      });

      if (res && res.error) {
        toast.error(`Settings save failed: ${res.error}`);
      } else {
        toast.success("Monitoring and detection settings saved successfully.");
      }
    } catch (err) {
      toast.error("Error saving settings.");
    }
  };

  const handleBrowseFolder = async () => {
    setBrowsing(true);
    setDirError("");
    try {
      const res = await browseLocalDirectory();
      if (res.status === "selected" && (res.path || res.directory)) {
        const chosen = res.path || res.directory || "";
        setDirectory(chosen);
        toast.info(`Selected folder: ${chosen}`);
      } else if (res.status === "error") {
        toast.error(`Folder picker error: ${res.error}`);
      }
    } catch (err: any) {
      toast.error(`Folder picker failed: ${err.message}`);
    } finally {
      setBrowsing(false);
    }
  };

  const handleUpdateProtectedFolder = async () => {
    if (!directory.trim()) {
      setDirError("Directory path cannot be empty.");
      toast.error("Please enter a valid directory path.");
      return;
    }

    setUpdatingDir(true);
    setDirError("");
    setDirSuccess("");

    try {
      const res = await updateProtectedDirectory(directory.trim());

      if (res.status === "updated") {
        setPreviousDirectory(res.previous_directory || currentDirectory);
        setCurrentDirectory(res.monitored_directory);
        setDirectory(res.monitored_directory);
        setMonitoringEnabled(Boolean(res.active));
        setDirSuccess(`PROTECTED FOLDER UPDATED · Watchdog ${res.active ? "ACTIVE" : "IDLE"}`);
        toast.success(`Protected directory updated to: ${res.monitored_directory}`);
      } else {
        const errorMsg = res.error || "Failed to update protected directory.";
        setDirError(errorMsg);
        toast.error(errorMsg);
      }
    } catch (err: any) {
      const errorMsg = err.response?.data?.error || err.message || "Failed to update protected directory.";
      setDirError(errorMsg);
      toast.error(errorMsg);
    } finally {
      setUpdatingDir(false);
    }
  };


  const handleToggleMonitoring = async () => {
    const nextState = !monitoringEnabled;
    setMonitoringEnabled(nextState);
    if (nextState) {
      const res = await startMonitoring(directory);
      if (res.status === "started") {
        toast.success(`Watchdog monitor started on: ${res.monitored_directory}`);
      }
    } else {
      const res = await stopMonitoring();
      if (res.status === "stopped") {
        toast.info("Watchdog monitor stopped.");
      }
    }
  };

  return (
    <div className="page-wrap settings-page">
      <div className="page-intro">
        <div>
          <span className="page-index">06 / SETTINGS</span>
          <h2>Console configuration</h2>
          <p>Configure Watchdog continuous monitoring, protected folders, detection sensitivity, and alert preferences.</p>
        </div>
        <span className="settings-mode">
          <i style={{ background: monitoringEnabled ? "#22c55e" : "#eab308" }} /> {monitoringEnabled ? "MONITORING ACTIVE" : "MONITORING IDLE"}
        </span>
      </div>

      <div className="settings-layout">
        <aside className="settings-index">
          <div className="selected">
            <MonitorCog size={15} />
            <span>Monitoring Control</span>
          </div>
          <div>
            <SlidersHorizontal size={15} />
            <span>Detection Policy</span>
          </div>
          <div>
            <Database size={15} />
            <span>Target Directories</span>
          </div>
          <div>
            <KeyRound size={15} />
            <span>Alert Preferences</span>
          </div>
        </aside>

        <section className="settings-form">
          {/* 1. DETECTION POLICY */}
          <div className="form-section">
            <div className="section-kicker">
              <SlidersHorizontal size={14} /> 1. Detection Policy
            </div>

            <label>
              Detection Sensitivity
              <select
                value={sensitivity}
                onChange={(e) => setSensitivity(e.target.value)}
              >
                <option value="LOW">LOW — Low false-positive rate (Higher threshold)</option>
                <option value="BALANCED">BALANCED — Standard locked operational threshold (0.69)</option>
                <option value="HIGH">HIGH — Strict early-warning sensitivity</option>
              </select>
              <small>Controls how aggressively suspicious behavioral activity is surfaced.</small>
            </label>

            <div style={{ marginTop: "14px", background: "rgba(15, 23, 42, 0.5)", padding: "12px 14px", border: "1px solid rgba(255, 255, 255, 0.06)", borderRadius: "2px" }}>
              <span style={{ fontSize: "9px", fontFamily: '"IBM Plex Mono", monospace', color: "#8a97a5", textTransform: "uppercase", letterSpacing: "0.06em" }}>
                Configured Response Mode:
              </span>
              <div style={{ fontSize: "12px", color: "var(--blue)", fontWeight: 500, marginTop: "4px", fontFamily: '"IBM Plex Mono", monospace' }}>
                DETECT → ALERT → LOG → REPORT
              </div>
              <small style={{ color: "#788796", display: "block", marginTop: "4px" }}>
                Safe non-destructive policy: Automated file deletion and process termination are disabled for safety.
              </small>
            </div>
          </div>

          {/* 2. TARGET DIRECTORIES */}
          <div className="form-section">
            <div className="section-kicker">
              <Database size={14} /> 2. Target Directories
            </div>

            <div style={{ display: "grid", gap: "10px" }}>
              <label>
                Protected directory (Continuous Monitoring)
                <div style={{ display: "flex", gap: "8px", marginTop: "4px" }}>
                  <input
                    value={directory}
                    onChange={(e) => {
                      setDirectory(e.target.value);
                      if (dirError) setDirError("");
                    }}
                    placeholder="e.g. C:\Users\<Username>\Downloads\ransomware_test"
                    style={{ flex: 1 }}
                    disabled={updatingDir || browsing}
                  />
                  <button
                    type="button"
                    onClick={handleBrowseFolder}
                    disabled={updatingDir || browsing}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                      background: "rgba(255, 255, 255, 0.05)",
                      border: "1px solid rgba(255, 255, 255, 0.2)",
                      color: "#e2e8f0",
                      padding: "0 14px",
                      fontSize: "10px",
                      fontFamily: '"IBM Plex Mono", monospace',
                      textTransform: "uppercase",
                      cursor: browsing ? "not-allowed" : "pointer",
                      whiteSpace: "nowrap",
                    }}
                    title="Select a folder using the native folder picker"
                  >
                    <FolderOpen size={13} />
                    {browsing ? "OPENING..." : "BROWSE"}
                  </button>
                  <button
                    type="button"
                    onClick={handleUpdateProtectedFolder}
                    disabled={updatingDir || browsing || !directory.trim()}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "6px",
                      background: "rgba(111, 168, 255, 0.12)",
                      border: "1px solid rgba(111, 168, 255, 0.4)",
                      color: "var(--blue)",
                      padding: "0 14px",
                      fontSize: "10px",
                      fontFamily: '"IBM Plex Mono", monospace',
                      textTransform: "uppercase",
                      cursor: (updatingDir || !directory.trim()) ? "not-allowed" : "pointer",
                      whiteSpace: "nowrap",
                    }}
                  >
                    <FolderSync size={13} />
                    {updatingDir ? "UPDATING MONITOR..." : "UPDATE PROTECTED FOLDER"}
                  </button>
                </div>
              </label>

              <div style={{ fontSize: "11px", color: "#8d98a6", marginTop: "2px", lineHeight: "1.5" }}>
                ARGUS continuously watches this folder for suspicious filesystem behavior.
              </div>

              {/* Status readout card */}
              <div
                style={{
                  background: "rgba(11, 16, 22, 0.7)",
                  border: "1px solid rgba(255, 255, 255, 0.08)",
                  padding: "12px 14px",
                  display: "grid",
                  gap: "6px",
                  fontSize: "10px",
                  fontFamily: '"IBM Plex Mono", monospace',
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span style={{ color: "#788796" }}>CURRENT PROTECTED TARGET:</span>
                  <span style={{ color: monitoringEnabled ? "var(--safe)" : "#eab308", fontWeight: 600 }}>
                    WATCHDOG {monitoringEnabled ? "ACTIVE" : "IDLE"}
                  </span>
                </div>
                <div style={{ color: "#dce5ed", wordBreak: "break-all", fontSize: "11px" }}>
                  {currentDirectory || "No directory configured"}
                </div>
                {previousDirectory && previousDirectory !== currentDirectory && (
                  <div style={{ color: "#62707f", fontSize: "9px", marginTop: "2px" }}>
                    PREVIOUS: {previousDirectory}
                  </div>
                )}
              </div>

              {dirSuccess && (
                <div
                  style={{
                    background: "rgba(112, 214, 160, 0.1)",
                    border: "1px solid rgba(112, 214, 160, 0.35)",
                    color: "var(--safe)",
                    padding: "8px 12px",
                    fontSize: "10px",
                    fontFamily: '"IBM Plex Mono", monospace',
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                  }}
                >
                  <ShieldCheck size={14} />
                  <span>{dirSuccess}</span>
                </div>
              )}

              {dirError && (
                <div
                  style={{
                    background: "rgba(242, 118, 118, 0.1)",
                    border: "1px solid rgba(242, 118, 118, 0.35)",
                    color: "var(--red)",
                    padding: "8px 12px",
                    fontSize: "10px",
                    fontFamily: '"IBM Plex Mono", monospace',
                  }}
                >
                  ERROR: {dirError}
                </div>
              )}

              <small style={{ color: "#62707f" }}>
                Absolute Windows path required (e.g. C:\Users\&lt;Username&gt;\Documents). System root drives (C:\) and OS directories (C:\Windows) are protected and cannot be monitored.
              </small>
            </div>
          </div>

          {/* 3. ALERT PREFERENCES */}
          <div className="form-section">
            <div className="section-kicker">
              <KeyRound size={14} /> 3. Alert Preferences
            </div>

            <label>
              Notification Level
              <select
                value={notifications}
                onChange={(e) => setNotifications(e.target.value)}
              >
                <option value="ALL">ALL — Show informational, warning, and critical alerts (Desktop + UI)</option>
                <option value="ALERTS_ONLY">ALERTS ONLY — Show only elevated security alerts (Desktop + UI)</option>
                <option value="NONE">NONE — Hide UI & Desktop alert popups (Backend logging continues)</option>
              </select>
            </label>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "-4px" }}>
              <small style={{ color: "#788796" }}>
                Native Windows toast alerts trigger even when browser is minimized or in the background.
              </small>
              <button
                type="button"
                onClick={async () => {
                  try {
                    const res = await testDesktopNotification();
                    if (res && (res.status === "success" || res.desktop_notification_sent)) {
                      toast.success("Desktop alert sent. Check Windows Notification Center.");
                    } else {
                      toast.error(`Desktop notification failed: ${res?.error || res?.message || "Unknown error"}`);
                    }
                  } catch (e: any) {
                    toast.error(`Desktop notification failed: ${e?.message || "Communication error"}`);
                  }
                }}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "6px",
                  padding: "4px 10px",
                  fontSize: "11px",
                  background: "rgba(255, 255, 255, 0.05)",
                  border: "1px solid rgba(255, 255, 255, 0.15)",
                  color: "#cbd5e1",
                  cursor: "pointer",
                }}
              >
                <Bell size={12} /> Test Desktop Alert
              </button>
            </div>
          </div>

          {/* 4. MONITORING STATUS */}
          <div className="form-section">
            <div className="section-kicker">
              <MonitorCog size={14} /> 4. Monitoring Status
            </div>

            <label className="toggle-row">
              <span>
                <strong>Watchdog Filesystem Observer</strong>
                <small>State: {monitoringEnabled ? "RUNNING" : "IDLE"} · Real-time event capture on target directory.</small>
              </span>
              <input
                type="checkbox"
                checked={monitoringEnabled}
                onChange={handleToggleMonitoring}
              />
              <i />
            </label>
          </div>

          <button className="save-button" onClick={handleSaveSettings} disabled={loading || updatingDir}>
            <Save size={15} /> Save general settings
          </button>
        </section>
      </div>
    </div>
  );
}

