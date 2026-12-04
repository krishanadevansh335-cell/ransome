import React, { useEffect, useRef, useState } from "react";
import ReactDOM from "react-dom";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FileCheck2,
  FileSearch,
  FolderOpen,
  FolderSearch2,
  Loader2,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Upload,
  X,
} from "lucide-react";
import {
  FolderCheckResult,
  StaticFileInspectionResult,
  browseLocalDirectory,
  getFolderCheckStatus,
  inspectStaticFile,
  startFolderCheck,
} from "../services/detectionApi";

interface DetectionModalProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigate?: (path: string) => void;
}

type ModalMode = "SELECT" | "FOLDER_CONFIG" | "FOLDER_OBSERVING" | "FOLDER_RESULT" | "FILE_CONFIG" | "FILE_INSPECTING" | "FILE_RESULT";

export default function DetectionModal({ isOpen, onClose, onNavigate }: DetectionModalProps) {
  const [mode, setMode] = useState<ModalMode>("SELECT");
  const [folderPath, setFolderPath] = useState("");
  const [folderError, setFolderError] = useState("");
  const [browsingFolder, setBrowsingFolder] = useState(false);
  const [sessionId, setSessionId] = useState("");
  const [folderResult, setFolderResult] = useState<FolderCheckResult | null>(null);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const [totalWindowSeconds, setTotalWindowSeconds] = useState(30);

  // File inspection states

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileResult, setFileResult] = useState<StaticFileInspectionResult | null>(null);
  const [fileError, setFileError] = useState("");
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Lock background body scroll while modal is open
  useEffect(() => {
    if (isOpen) {
      const originalOverflow = document.body.style.overflow;
      document.body.style.overflow = "hidden";
      return () => {
        document.body.style.overflow = originalOverflow;
      };
    }
  }, [isOpen]);

  // Reset state when opened or closed
  useEffect(() => {
    if (!isOpen) {
      setMode("SELECT");
      setFolderError("");
      setFileError("");
      setFolderResult(null);
      setFileResult(null);
      setSelectedFile(null);
      setElapsedSeconds(0);
      setSessionId("");
    }
  }, [isOpen]);

  // Polling for folder check observation
  useEffect(() => {
    if (mode !== "FOLDER_OBSERVING" || !sessionId) return;

    let isSubscribed = true;
    const startTime = Date.now();

    const timer = setInterval(() => {
      const elapsed = Math.floor((Date.now() - startTime) / 1000);
      setElapsedSeconds(elapsed);
    }, 500);

    const poller = setInterval(async () => {
      try {
        const res = await getFolderCheckStatus(sessionId);
        if (!isSubscribed) return;

        if (res.events_observed !== undefined) {
          setFolderResult(res);
        }

        if (res.status === "COMPLETED" || res.status === "NO_ACTIVITY_OBSERVED" || res.status === "FAILED") {
          clearInterval(poller);
          clearInterval(timer);
          setFolderResult(res);
          setMode("FOLDER_RESULT");
        }
      } catch (err: any) {
        console.warn("Folder check poll error:", err);
      }
    }, 1000);

    return () => {
      isSubscribed = false;
      clearInterval(poller);
      clearInterval(timer);
    };
  }, [mode, sessionId]);

  if (!isOpen) return null;

  const handleBrowseFolderCheck = async () => {
    setBrowsingFolder(true);
    setFolderError("");
    try {
      const res = await browseLocalDirectory();
      if (res.status === "selected" && (res.path || res.directory)) {
        setFolderPath(res.path || res.directory || "");
      } else if (res.status === "error") {
        setFolderError(res.error || "Failed to open folder picker.");
      }
    } catch (err: any) {
      setFolderError(err.message || "Failed to open folder picker.");
    } finally {
      setBrowsingFolder(false);
    }
  };

  const handleStartFolderCheck = async () => {
    if (!folderPath.trim()) {
      setFolderError("Please provide a valid directory path.");
      return;
    }

    setFolderError("");
    setElapsedSeconds(0);
    setFolderResult(null);

    try {
      const res = await startFolderCheck(folderPath.trim(), 30);
      if (res.status === "OBSERVING" || res.status === "STARTING") {
        setSessionId(res.session_id);
        setTotalWindowSeconds(res.duration_seconds || 30);
        setMode("FOLDER_OBSERVING");
      } else if (res.error) {
        setFolderError(res.error);
      }
    } catch (err: any) {
      setFolderError(err.response?.data?.error || err.message || "Failed to start folder observation.");
    }
  };


  const handleStartFileInspection = async () => {
    if (!selectedFile) {
      setFileError("Please select a file to inspect.");
      return;
    }

    setFileError("");
    setMode("FILE_INSPECTING");

    try {
      const res = await inspectStaticFile(selectedFile);
      setFileResult(res);
      setMode("FILE_RESULT");
    } catch (err: any) {
      setFileError(err.response?.data?.error || err.message || "Failed to inspect file.");
      setMode("FILE_CONFIG");
    }
  };

  const progressPercent = Math.min(100, Math.round((elapsedSeconds / totalWindowSeconds) * 100));

  const modalContent = (
    <div
      className="modal-overlay"
      style={{
        position: "fixed",
        inset: 0,
        backgroundColor: "rgba(4, 7, 10, 0.85)",
        backdropFilter: "blur(10px)",
        zIndex: 99999,
        display: "flex",
        justifyContent: "center",
        alignItems: "center",
        padding: "24px",
        overflow: "hidden",
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget && mode !== "FOLDER_OBSERVING") {
          onClose();
        }
      }}
    >
      <div
        className="modal-container"
        style={{
          width: "min(720px, 100%)",
          maxHeight: "calc(100dvh - 48px)",
          display: "flex",
          flexDirection: "column",
          background: "linear-gradient(135deg, rgba(14, 20, 27, 0.98), rgba(8, 12, 16, 0.99))",
          border: "1px solid rgba(111, 168, 255, 0.25)",
          boxShadow: "0 24px 60px rgba(0, 0, 0, 0.75), 0 0 0 1px rgba(255, 255, 255, 0.05)",
          position: "relative",
          color: "#e2e8f0",
          fontFamily: '"Space Grotesk", sans-serif',
          overflow: "hidden",
        }}
      >
        {/* Modal Close Button */}
        <button
          onClick={onClose}
          style={{
            position: "absolute",
            top: "20px",
            right: "20px",
            background: "none",
            border: "1px solid rgba(255, 255, 255, 0.1)",
            color: "#8da0b5",
            width: "30px",
            height: "30px",
            display: "grid",
            placeItems: "center",
            cursor: "pointer",
            zIndex: 10,
          }}
          aria-label="Close modal"
        >
          <X size={16} />
        </button>

        {/* Fixed Modal Header */}
        <div style={{ padding: "28px 32px 18px 32px", borderBottom: "1px solid rgba(111, 168, 255, 0.12)", flexShrink: 0 }}>
          <div
            style={{
              fontSize: "9px",
              fontFamily: '"IBM Plex Mono", monospace',
              color: "var(--blue)",
              letterSpacing: "0.14em",
              textTransform: "uppercase",
              display: "flex",
              alignItems: "center",
              gap: "6px",
            }}
          >
            <Activity size={12} /> ON-DEMAND SECURITY SCAN
          </div>
          <h2
            style={{
              margin: "6px 0 4px",
              fontSize: "24px",
              fontWeight: 500,
              letterSpacing: "-0.04em",
              color: "#f8fafc",
            }}
          >
            RUN DETECTION
          </h2>
          <p style={{ margin: 0, color: "#8d9cae", fontSize: "13px" }}>
            Choose a target for an on-demand security check.
          </p>
        </div>

        {/* Scrollable Modal Body */}
        <div style={{ padding: "24px 32px 28px 32px", overflowY: "auto", flexGrow: 1 }}>
          {/* ------------------------------------------------------------- */}
          {/* MODE: SELECT */}
          {/* ------------------------------------------------------------- */}
          {mode === "SELECT" && (
            <div style={{ display: "grid", gap: "16px" }}>

            {/* Option 1: Folder Check */}
            <div
              onClick={() => setMode("FOLDER_CONFIG")}
              role="button"
              tabIndex={0}
              style={{
                display: "grid",
                gridTemplateColumns: "48px 1fr auto",
                alignItems: "center",
                gap: "18px",
                padding: "20px 22px",
                border: "1px solid rgba(111, 168, 255, 0.2)",
                background: "rgba(11, 16, 23, 0.6)",
                cursor: "pointer",
                transition: "all 0.2s ease",
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.borderColor = "var(--blue)";
                e.currentTarget.style.background = "rgba(111, 168, 255, 0.08)";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.borderColor = "rgba(111, 168, 255, 0.2)";
                e.currentTarget.style.background = "rgba(11, 16, 23, 0.6)";
              }}
            >
              <div
                style={{
                  width: "48px",
                  height: "48px",
                  display: "grid",
                  placeItems: "center",
                  border: "1px solid rgba(111, 168, 255, 0.3)",
                  color: "var(--blue)",
                  background: "rgba(111, 168, 255, 0.08)",
                }}
              >
                <FolderSearch2 size={24} />
              </div>
              <div>
                <div style={{ fontSize: "15px", fontWeight: 500, color: "#f1f5f9" }}>FOLDER CHECK</div>
                <div style={{ fontSize: "12px", color: "#8c9cb0", marginTop: "3px" }}>
                  Observe a folder for 30 seconds using the 33-feature RandomForest behavioral classifier.
                </div>
              </div>
              <ArrowRight size={18} color="var(--blue)" />
            </div>

            {/* Option 2: File Inspection */}
            <div
              onClick={() => setMode("FILE_CONFIG")}
              role="button"
              tabIndex={0}
              style={{
                display: "grid",
                gridTemplateColumns: "48px 1fr auto",
                alignItems: "center",
                gap: "18px",
                padding: "20px 22px",
                border: "1px solid rgba(112, 214, 160, 0.2)",
                background: "rgba(11, 16, 23, 0.6)",
                cursor: "pointer",
                transition: "all 0.2s ease",
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.borderColor = "var(--safe)";
                e.currentTarget.style.background = "rgba(112, 214, 160, 0.08)";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.borderColor = "rgba(112, 214, 160, 0.2)";
                e.currentTarget.style.background = "rgba(11, 16, 23, 0.6)";
              }}
            >
              <div
                style={{
                  width: "48px",
                  height: "48px",
                  display: "grid",
                  placeItems: "center",
                  border: "1px solid rgba(112, 214, 160, 0.3)",
                  color: "var(--safe)",
                  background: "rgba(112, 214, 160, 0.08)",
                }}
              >
                <FileSearch size={24} />
              </div>
              <div>
                <div style={{ fontSize: "15px", fontWeight: 500, color: "#f1f5f9" }}>FILE INSPECTION</div>
                <div style={{ fontSize: "12px", color: "#8c9cb0", marginTop: "3px" }}>
                  Inspect a single file using safe static analysis (metadata, SHA-256 hash, and Shannon entropy).
                </div>
              </div>
              <ArrowRight size={18} color="var(--safe)" />
            </div>
          </div>
        )}

        {/* ------------------------------------------------------------- */}
        {/* MODE: FOLDER_CONFIG */}
        {/* ------------------------------------------------------------- */}
        {mode === "FOLDER_CONFIG" && (
          <div style={{ display: "grid", gap: "16px" }}>
            <label style={{ display: "grid", gap: "8px", fontSize: "11px", fontFamily: '"IBM Plex Mono", monospace', color: "#94a3b8" }}>
              TARGET FOLDER PATH
              <div style={{ display: "flex", gap: "8px" }}>
                <input
                  value={folderPath}
                  onChange={(e) => {
                    setFolderPath(e.target.value);
                    if (folderError) setFolderError("");
                  }}
                  placeholder="e.g. C:\Users\<Username>\Downloads\SuspiciousFolder"
                  style={{
                    flex: 1,
                    height: "42px",
                    background: "#080c10",
                    border: "1px solid #283543",
                    color: "#f1f5f9",
                    padding: "0 12px",
                    fontSize: "12px",
                  }}
                  disabled={browsingFolder}
                  autoFocus
                />
                <button
                  type="button"
                  onClick={handleBrowseFolderCheck}
                  disabled={browsingFolder}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                    background: "rgba(255, 255, 255, 0.05)",
                    border: "1px solid rgba(255, 255, 255, 0.2)",
                    color: "#e2e8f0",
                    padding: "0 16px",
                    fontSize: "11px",
                    fontFamily: '"IBM Plex Mono", monospace',
                    cursor: browsingFolder ? "not-allowed" : "pointer",
                    whiteSpace: "nowrap",
                  }}
                  title="Select a folder using the native folder picker"
                >
                  <FolderOpen size={14} />
                  {browsingFolder ? "OPENING..." : "BROWSE"}
                </button>
              </div>
            </label>


            <div style={{ fontSize: "11px", color: "#788796", lineHeight: "1.5" }}>
              ARGUS will monitor this folder in an isolated 30-second observation window and pass any recorded activity through the locked 33-feature RandomForest pipeline.
            </div>

            {folderError && (
              <div style={{ background: "rgba(242, 118, 118, 0.1)", border: "1px solid rgba(242, 118, 118, 0.4)", color: "var(--red)", padding: "10px 14px", fontSize: "11px", fontFamily: '"IBM Plex Mono", monospace' }}>
                ERROR: {folderError}
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "space-between", gap: "12px", marginTop: "10px" }}>
              <button
                type="button"
                onClick={() => setMode("SELECT")}
                style={{
                  background: "transparent",
                  border: "1px solid rgba(255, 255, 255, 0.15)",
                  color: "#94a3b8",
                  padding: "10px 16px",
                  fontSize: "11px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  cursor: "pointer",
                }}
              >
                BACK
              </button>
              <button
                type="button"
                onClick={handleStartFolderCheck}
                disabled={!folderPath.trim()}
                style={{
                  background: "rgba(111, 168, 255, 0.15)",
                  border: "1px solid var(--blue)",
                  color: "var(--blue)",
                  padding: "10px 20px",
                  fontSize: "11px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  fontWeight: 600,
                  cursor: folderPath.trim() ? "pointer" : "not-allowed",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <FolderSearch2 size={15} /> START FOLDER CHECK
              </button>
            </div>
          </div>
        )}

        {/* ------------------------------------------------------------- */}
        {/* MODE: FOLDER_OBSERVING */}
        {/* ------------------------------------------------------------- */}
        {mode === "FOLDER_OBSERVING" && (
          <div style={{ display: "grid", gap: "20px", padding: "10px 0" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
              <Loader2 size={24} color="var(--blue)" className="animate-spin" />
              <div>
                <div style={{ fontSize: "16px", fontWeight: 500, color: "#f8fafc" }}>
                  ANALYZING FOLDER BEHAVIOR
                </div>
                <div style={{ fontSize: "11px", fontFamily: '"IBM Plex Mono", monospace', color: "#8da0b5", wordBreak: "break-all" }}>
                  {folderPath}
                </div>
              </div>
            </div>

            {/* Progress Bar */}
            <div style={{ display: "grid", gap: "8px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: "10px", fontFamily: '"IBM Plex Mono", monospace', color: "#788796" }}>
                <span>OBSERVATION WINDOW: {totalWindowSeconds} SECONDS</span>
                <span style={{ color: "var(--blue)", fontWeight: 600 }}>{progressPercent}% ({elapsedSeconds}s / {totalWindowSeconds}s)</span>
              </div>
              <div style={{ height: "6px", background: "#1b2530", width: "100%", overflow: "hidden" }}>
                <div
                  style={{
                    height: "100%",
                    width: `${progressPercent}%`,
                    background: "linear-gradient(90deg, var(--blue), #93c5fd)",
                    transition: "width 0.5s ease",
                  }}
                />
              </div>
            </div>

            {/* Live Observation Readouts */}
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(3, 1fr)",
                gap: "12px",
                background: "rgba(11, 16, 23, 0.7)",
                border: "1px solid rgba(255, 255, 255, 0.08)",
                padding: "16px",
                fontFamily: '"IBM Plex Mono", monospace',
              }}
            >
              <div>
                <span style={{ fontSize: "9px", color: "#64748b" }}>STATUS</span>
                <div style={{ fontSize: "13px", color: "var(--amber)", fontWeight: 600, marginTop: "3px" }}>
                  OBSERVING
                </div>
              </div>
              <div>
                <span style={{ fontSize: "9px", color: "#64748b" }}>EVENTS CAPTURED</span>
                <div style={{ fontSize: "18px", color: "#f8fafc", fontWeight: 600, marginTop: "2px" }}>
                  {folderResult?.events_observed ?? 0}
                </div>
              </div>
              <div>
                <span style={{ fontSize: "9px", color: "#64748b" }}>CLASSIFIER</span>
                <div style={{ fontSize: "11px", color: "var(--blue)", marginTop: "4px" }}>
                  RandomForest v1.0.0
                </div>
              </div>
            </div>

            <div style={{ fontSize: "11px", color: "#64748b", fontFamily: '"IBM Plex Mono", monospace', textAlign: "center" }}>
              Continuous background monitoring remains active on protected directories.
            </div>
          </div>
        )}

        {/* ------------------------------------------------------------- */}
        {/* MODE: FOLDER_RESULT */}
        {/* ------------------------------------------------------------- */}
        {mode === "FOLDER_RESULT" && folderResult && (
          <div style={{ display: "grid", gap: "18px" }}>
            {folderResult.status === "NO_ACTIVITY_OBSERVED" ? (
              /* Zero activity clean state */
              <div
                style={{
                  border: "1px solid rgba(112, 214, 160, 0.3)",
                  background: "rgba(112, 214, 160, 0.05)",
                  padding: "20px 24px",
                  display: "grid",
                  gap: "12px",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: "10px", color: "var(--safe)" }}>
                  <ShieldCheck size={24} />
                  <div style={{ fontSize: "16px", fontWeight: 600 }}>NO ACTIVITY OBSERVED</div>
                </div>
                <p style={{ margin: 0, fontSize: "13px", color: "#a1b1c2", lineHeight: "1.5" }}>
                  No filesystem activity was detected in <code style={{ color: "#e2e8f0" }}>{folderResult.directory}</code> during the 30-second observation window.
                </p>
                <div style={{ fontSize: "10px", fontFamily: '"IBM Plex Mono", monospace', color: "#718294" }}>
                  Behavioral ML inference was safely skipped to avoid generating empty zero-feature predictions.
                </div>
              </div>
            ) : folderResult.status === "COMPLETED" ? (
              /* Completed detection result */
              <div style={{ display: "grid", gap: "16px" }}>
                {/* Result Status Banner */}
                {(() => {
                  const pred = folderResult.prediction?.classification || "SAFE";
                  const isSafe = pred === "SAFE";
                  const riskLevel = folderResult.risk_decision?.risk_level || "LOW";
                  const bannerColor = isSafe ? "var(--safe)" : riskLevel === "CRITICAL" ? "var(--red)" : "var(--amber)";

                  return (
                    <div
                      style={{
                        border: `1px solid ${bannerColor}`,
                        background: isSafe ? "rgba(112, 214, 160, 0.08)" : "rgba(242, 118, 118, 0.12)",
                        padding: "18px 22px",
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
                        {isSafe ? <ShieldCheck size={28} color={bannerColor} /> : <AlertOctagon size={28} color={bannerColor} />}
                        <div>
                          <div style={{ fontSize: "9px", fontFamily: '"IBM Plex Mono", monospace', color: bannerColor, letterSpacing: "0.1em" }}>
                            PREDICTION RESULT
                          </div>
                          <div style={{ fontSize: "22px", fontWeight: 700, color: bannerColor }}>
                            {pred}
                          </div>
                        </div>
                      </div>

                      <div style={{ textAlign: "right", fontFamily: '"IBM Plex Mono", monospace' }}>
                        <div style={{ fontSize: "9px", color: "#788796" }}>CONFIDENCE</div>
                        <div style={{ fontSize: "18px", fontWeight: 600, color: "#f8fafc" }}>
                          {folderResult.prediction?.confidence ?? 99.0}%
                        </div>
                      </div>
                    </div>
                  );
                })()}

                {/* Grid details */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(3, 1fr)",
                    gap: "10px",
                    background: "rgba(11, 16, 23, 0.7)",
                    border: "1px solid rgba(255, 255, 255, 0.08)",
                    padding: "14px 16px",
                    fontFamily: '"IBM Plex Mono", monospace',
                    fontSize: "10px",
                  }}
                >
                  <div>
                    <span style={{ color: "#64748b" }}>OBSERVED EVENTS</span>
                    <div style={{ fontSize: "14px", color: "#f8fafc", fontWeight: 600, marginTop: "2px" }}>
                      {folderResult.events_observed}
                    </div>
                  </div>
                  <div>
                    <span style={{ color: "#64748b" }}>RISK SCORE</span>
                    <div style={{ fontSize: "14px", color: (folderResult.risk_decision?.risk_score ?? 0) > 50 ? "var(--red)" : "var(--safe)", fontWeight: 600, marginTop: "2px" }}>
                      {folderResult.risk_decision?.risk_score ?? 0} ({folderResult.risk_decision?.risk_level ?? "LOW"})
                    </div>
                  </div>
                  <div>
                    <span style={{ color: "#64748b" }}>MODEL</span>
                    <div style={{ fontSize: "11px", color: "var(--blue)", marginTop: "3px" }}>
                      RandomForest v1.0.0
                    </div>
                  </div>
                </div>

                {/* Behavioral Evidence Summary */}
                {folderResult.features && (
                  <div
                    style={{
                      background: "rgba(8, 12, 17, 0.7)",
                      border: "1px solid rgba(255, 255, 255, 0.06)",
                      padding: "14px 16px",
                      display: "grid",
                      gap: "8px",
                      fontSize: "11px",
                      fontFamily: '"IBM Plex Mono", monospace',
                    }}
                  >
                    <div style={{ fontSize: "9px", color: "#788796", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                      BEHAVIORAL EVIDENCE (LAYER 2 · 33 FEATURES)
                    </div>
                    <div style={{ display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: "6px 14px", color: "#cbd5e1", fontSize: "10px" }}>
                      <div>Created: <strong style={{ color: "#f8fafc" }}>{folderResult.features.files_created ?? 0}</strong></div>
                      <div>Modified: <strong style={{ color: "#f8fafc" }}>{folderResult.features.files_modified ?? 0}</strong></div>
                      <div>Deleted: <strong style={{ color: "#f8fafc" }}>{folderResult.features.files_deleted ?? 0}</strong></div>
                      <div>Renamed: <strong style={{ color: "#f8fafc" }}>{folderResult.features.files_renamed ?? 0}</strong></div>
                      <div>Events/sec: <strong style={{ color: "#f8fafc" }}>{folderResult.features.events_per_second ?? 0}</strong></div>
                      <div>Unique files: <strong style={{ color: "#f8fafc" }}>{folderResult.features.unique_files_affected ?? 0}</strong></div>
                      <div>Avg entropy: <strong style={{ color: "#f8fafc" }}>{folderResult.features.average_entropy ?? 0}</strong></div>
                      <div>Max entropy: <strong style={{ color: "#f8fafc" }}>{folderResult.features.maximum_entropy ?? 0}</strong></div>
                    </div>
                  </div>
                )}

                {/* Stage 2: Ransomware Type Triage */}
                {folderResult.triage && (
                  <div
                    style={{
                      background: "rgba(8, 12, 17, 0.7)",
                      border: "1px solid rgba(255, 255, 255, 0.08)",
                      padding: "14px 16px",
                      display: "grid",
                      gap: "8px",
                      fontSize: "11px",
                      fontFamily: '"IBM Plex Mono", monospace',
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span style={{ fontSize: "9px", color: "#788796", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                        STAGE 2 · IDENTIFIED THREAT TYPE
                      </span>
                      <span style={{ padding: "2px 8px", background: "rgba(242, 118, 118, 0.15)", border: "1px solid rgba(242, 118, 118, 0.45)", color: "var(--red)", fontWeight: 600 }}>
                        {folderResult.triage.ransomware_type} ({Math.round((folderResult.triage.confidence ?? 0) * 100)}%)
                      </span>
                    </div>
                    <ul style={{ margin: 0, paddingLeft: "16px", color: "#cbd5e1", fontSize: "10px", display: "grid", gap: "4px" }}>
                      {(folderResult.triage.matched_indicators || []).map((ind, idx) => (
                        <li key={idx}>{ind}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Stage 3: Interactive Response Rulebook */}
                {folderResult.rulebook?.phases && (
                  <div
                    style={{
                      background: "rgba(8, 12, 17, 0.7)",
                      border: "1px solid rgba(255, 255, 255, 0.08)",
                      padding: "14px 16px",
                      display: "grid",
                      gap: "10px",
                      fontSize: "11px",
                      fontFamily: '"IBM Plex Mono", monospace',
                    }}
                  >
                    <div style={{ fontSize: "9px", color: "#788796", textTransform: "uppercase", letterSpacing: "0.08em" }}>
                      STAGE 3 · RESPONSE RULEBOOK ({folderResult.rulebook.ransomware_type})
                    </div>
                    {Object.entries(folderResult.rulebook.phases).map(([phase, steps]) => (
                      <div key={phase} style={{ display: "grid", gap: "4px" }}>
                        <div style={{ fontSize: "10px", color: "var(--blue)", fontWeight: 600 }}>{phase}</div>
                        {steps.map((st) => (
                          <label key={st.id} style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "10px", color: "#cbd5e1", cursor: "pointer" }}>
                            <input
                              type="checkbox"
                              checked={!!checkedSteps[st.id]}
                              onChange={() => setCheckedSteps((prev) => ({ ...prev, [st.id]: !prev[st.id] }))}
                            />
                            <span style={{ textDecoration: checkedSteps[st.id] ? "line-through" : "none" }}>
                              {st.step}
                            </span>
                            {st.requires_approval && (
                              <span style={{ fontSize: "9px", color: "#f59e0b" }}>[Approval Req]</span>
                            )}
                          </label>
                        ))}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              /* Failed state */
              <div style={{ background: "rgba(242, 118, 118, 0.1)", border: "1px solid rgba(242, 118, 118, 0.4)", color: "var(--red)", padding: "16px", display: "grid", gap: "6px" }}>
                <strong>CHECK FAILED</strong>
                <span style={{ fontSize: "12px" }}>{folderResult.error || "Observation session could not be completed."}</span>
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "8px" }}>
              <button
                type="button"
                onClick={() => {
                  setMode("FOLDER_CONFIG");
                  setFolderResult(null);
                }}
                style={{
                  background: "transparent",
                  border: "1px solid rgba(255, 255, 255, 0.2)",
                  color: "#94a3b8",
                  padding: "8px 16px",
                  fontSize: "11px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  cursor: "pointer",
                }}
              >
                RUN AGAIN
              </button>
              <button
                type="button"
                onClick={onClose}
                style={{
                  background: "rgba(111, 168, 255, 0.15)",
                  border: "1px solid var(--blue)",
                  color: "var(--blue)",
                  padding: "8px 18px",
                  fontSize: "11px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                CLOSE
              </button>
            </div>
          </div>
        )}

        {/* ------------------------------------------------------------- */}
        {/* MODE: FILE_CONFIG */}
        {/* ------------------------------------------------------------- */}
        {mode === "FILE_CONFIG" && (
          <div style={{ display: "grid", gap: "16px" }}>
            <input
              type="file"
              ref={fileInputRef}
              style={{ display: "none" }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) {
                  setSelectedFile(f);
                  if (fileError) setFileError("");
                }
              }}
            />

            {/* Custom file selector area */}
            <div
              onClick={() => fileInputRef.current?.click()}
              role="button"
              tabIndex={0}
              style={{
                border: "2px dashed rgba(112, 214, 160, 0.35)",
                background: "rgba(112, 214, 160, 0.03)",
                padding: "36px 20px",
                textAlign: "center",
                cursor: "pointer",
                display: "grid",
                placeItems: "center",
                gap: "10px",
              }}
            >
              <Upload size={32} color="var(--safe)" />
              <div>
                <div style={{ fontSize: "14px", fontWeight: 500, color: "#f8fafc" }}>
                  {selectedFile ? selectedFile.name : "Click to select a local file"}
                </div>
                <div style={{ fontSize: "11px", color: "#788796", marginTop: "4px" }}>
                  {selectedFile
                    ? `${(selectedFile.size / 1024).toFixed(1)} KB · Ready for static analysis`
                    : "Supports any format. The file will be inspected without execution."}
                </div>
              </div>
            </div>

            {fileError && (
              <div style={{ background: "rgba(242, 118, 118, 0.1)", border: "1px solid rgba(242, 118, 118, 0.4)", color: "var(--red)", padding: "10px 14px", fontSize: "11px", fontFamily: '"IBM Plex Mono", monospace' }}>
                ERROR: {fileError}
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "space-between", gap: "12px", marginTop: "10px" }}>
              <button
                type="button"
                onClick={() => setMode("SELECT")}
                style={{
                  background: "transparent",
                  border: "1px solid rgba(255, 255, 255, 0.15)",
                  color: "#94a3b8",
                  padding: "10px 16px",
                  fontSize: "11px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  cursor: "pointer",
                }}
              >
                BACK
              </button>
              <button
                type="button"
                onClick={handleStartFileInspection}
                disabled={!selectedFile}
                style={{
                  background: "rgba(112, 214, 160, 0.15)",
                  border: "1px solid var(--safe)",
                  color: "var(--safe)",
                  padding: "10px 20px",
                  fontSize: "11px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  fontWeight: 600,
                  cursor: selectedFile ? "pointer" : "not-allowed",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <FileCheck2 size={15} /> INSPECT FILE
              </button>
            </div>
          </div>
        )}

        {/* ------------------------------------------------------------- */}
        {/* MODE: FILE_INSPECTING */}
        {/* ------------------------------------------------------------- */}
        {mode === "FILE_INSPECTING" && (
          <div style={{ display: "grid", placeItems: "center", gap: "16px", padding: "36px 0", textAlign: "center" }}>
            <Loader2 size={36} color="var(--safe)" className="animate-spin" />
            <div>
              <div style={{ fontSize: "17px", fontWeight: 500, color: "#f8fafc" }}>INSPECTING FILE</div>
              <div style={{ fontSize: "12px", color: "#8da0b5", marginTop: "4px" }}>
                Calculating file metadata, Shannon entropy, and SHA-256 hash.
              </div>
            </div>
            <div style={{ fontSize: "10px", fontFamily: '"IBM Plex Mono", monospace', color: "#64748b" }}>
              Non-destructive static assessment · File is never executed.
            </div>
          </div>
        )}

        {/* ------------------------------------------------------------- */}
        {/* MODE: FILE_RESULT */}
        {/* ------------------------------------------------------------- */}
        {mode === "FILE_RESULT" && fileResult && (
          <div style={{ display: "grid", gap: "18px" }}>
            {/* Header / Assessment card */}
            <div
              style={{
                border: "1px solid rgba(112, 214, 160, 0.35)",
                background: "rgba(112, 214, 160, 0.06)",
                padding: "18px 22px",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
              }}
            >
              <div>
                <div style={{ fontSize: "9px", fontFamily: '"IBM Plex Mono", monospace', color: "var(--safe)", letterSpacing: "0.1em" }}>
                  STATIC ASSESSMENT
                </div>
                <div style={{ fontSize: "18px", fontWeight: 700, color: "#f8fafc", marginTop: "2px" }}>
                  {fileResult.static_assessment}
                </div>
              </div>
              <div style={{ textAlign: "right", fontFamily: '"IBM Plex Mono", monospace' }}>
                <span style={{ fontSize: "9px", color: "#788796" }}>RISK INDICATION</span>
                <div style={{ fontSize: "14px", fontWeight: 600, color: fileResult.risk_indication === "HIGH" ? "var(--red)" : fileResult.risk_indication === "GUARDED" ? "var(--amber)" : "var(--safe)" }}>
                  {fileResult.risk_indication}
                </div>
              </div>
            </div>

            {/* File attributes table */}
            <div
              style={{
                background: "rgba(11, 16, 23, 0.75)",
                border: "1px solid rgba(255, 255, 255, 0.08)",
                padding: "16px",
                display: "grid",
                gap: "10px",
                fontSize: "11px",
                fontFamily: '"IBM Plex Mono", monospace',
              }}
            >
              <div style={{ display: "grid", gridTemplateColumns: "120px 1fr", gap: "8px" }}>
                <span style={{ color: "#788796" }}>FILENAME:</span>
                <span style={{ color: "#f1f5f9", wordBreak: "break-all" }}>{fileResult.filename}</span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "120px 1fr", gap: "8px" }}>
                <span style={{ color: "#788796" }}>EXTENSION:</span>
                <span style={{ color: "#f1f5f9" }}>{fileResult.extension || "(none)"}</span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "120px 1fr", gap: "8px" }}>
                <span style={{ color: "#788796" }}>SIZE:</span>
                <span style={{ color: "#f1f5f9" }}>{fileResult.size_bytes.toLocaleString()} bytes</span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "120px 1fr", gap: "8px" }}>
                <span style={{ color: "#788796" }}>ENTROPY:</span>
                <span style={{ color: fileResult.entropy > 7.2 ? "var(--amber)" : "var(--safe)", fontWeight: 600 }}>
                  {fileResult.entropy.toFixed(2)} / 8.00
                </span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "120px 1fr", gap: "8px" }}>
                <span style={{ color: "#788796" }}>SHA-256:</span>
                <span style={{ color: "#cbd5e1", fontSize: "10px", wordBreak: "break-all" }}>{fileResult.sha256}</span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "120px 1fr", gap: "8px" }}>
                <span style={{ color: "#788796" }}>EXECUTABLE:</span>
                <span style={{ color: fileResult.is_executable ? "var(--amber)" : "#94a3b8" }}>{fileResult.is_executable ? "YES" : "NO"}</span>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "120px 1fr", gap: "8px" }}>
                <span style={{ color: "#788796" }}>SUSPICIOUS EXT:</span>
                <span style={{ color: fileResult.is_suspicious_extension ? "var(--red)" : "#94a3b8" }}>{fileResult.is_suspicious_extension ? "YES" : "NO"}</span>
              </div>
            </div>

            {/* Explicit Notice: Behavioral ML Not Performed */}
            <div
              style={{
                background: "rgba(15, 23, 42, 0.6)",
                border: "1px solid rgba(255, 255, 255, 0.08)",
                padding: "12px 14px",
                display: "grid",
                gap: "4px",
                fontSize: "11px",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontFamily: '"IBM Plex Mono", monospace' }}>
                <span style={{ color: "#94a3b8" }}>BEHAVIORAL ML:</span>
                <strong style={{ color: "var(--amber)", fontSize: "10px" }}>NOT PERFORMED</strong>
              </div>
              <p style={{ margin: "4px 0 0", color: "#788796", fontSize: "10px", lineHeight: "1.4" }}>
                {fileResult.reason || "Single-file static inspection does not provide the 33 behavioral features required by the live ransomware classifier."}
              </p>
            </div>

            <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "6px" }}>
              <button
                type="button"
                onClick={() => {
                  setMode("FILE_CONFIG");
                  setSelectedFile(null);
                  setFileResult(null);
                }}
                style={{
                  background: "transparent",
                  border: "1px solid rgba(255, 255, 255, 0.2)",
                  color: "#94a3b8",
                  padding: "8px 16px",
                  fontSize: "11px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  cursor: "pointer",
                }}
              >
                INSPECT ANOTHER FILE
              </button>
              <button
                type="button"
                onClick={onClose}
                style={{
                  background: "rgba(112, 214, 160, 0.15)",
                  border: "1px solid var(--safe)",
                  color: "var(--safe)",
                  padding: "8px 18px",
                  fontSize: "11px",
                  fontFamily: '"IBM Plex Mono", monospace',
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                CLOSE
              </button>
            </div>
          </div>
        )}
        </div>
      </div>
    </div>
  );

  return ReactDOM.createPortal(modalContent, document.body);
}

