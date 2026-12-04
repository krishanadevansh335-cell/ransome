import { useEffect, useState } from "react";
import SecurityState from "../components/SecurityState";
import SignalRail from "../components/SignalRail";
import LiveEventStream, { canonicalEventType } from "../components/LiveEventStream";
import BehaviorProfile from "../components/BehaviorProfile";
import MLInference from "../components/MLInference";
import LocationActivity from "../components/LocationActivity";
import DetectionTimeline from "../components/DetectionTimeline";
import ThreatState from "../components/ThreatState";
import { getMonitoringState, getLiveEvents, getMonitoringMetrics, getMonitoredLocations, formatEventTime } from "../services/monitoringApi";
import { getLatestPrediction, getModelMetadata, ModelMetadataResponse } from "../services/predictionApi";
import { socketService } from "../services/socketService";

export default function Dashboard() {
  const [stateData, setStateData] = useState<any>(null);
  const [eventsData, setEventsData] = useState<any[]>([]);
  const [metricsData, setMetricsData] = useState<any[]>([]);
  const [locationsData, setLocationsData] = useState<any[]>([]);
  const [fileDetails, setFileDetails] = useState<any>({});
  const [predictionData, setPredictionData] = useState<any>(null);
  const [modelMetadata, setModelMetadata] = useState<ModelMetadataResponse | null>(null);
  const [error, setError] = useState(false);
  const [threatDismissed, setThreatDismissed] = useState(false);

  const fetchData = async () => {
    try {
      const [st, ev, mt, loc, pred, meta] = await Promise.all([
        getMonitoringState(),
        getLiveEvents(50),
        getMonitoringMetrics(),
        getMonitoredLocations(),
        getLatestPrediction(),
        getModelMetadata().catch(() => null),
      ]);

      setStateData(st);
      const rawEvents = ev?.events || [];
      const normalizedEvents = rawEvents.map((e: any) => {
        const normType = canonicalEventType(e.event_type || e.type);
        const sourcePath = e.source_path || e.src_path || null;
        const destPath = e.destination_path || e.dest_path || null;
        const filePath = destPath || e.file_path || e.path || sourcePath || "";
        const fileName = e.file_name || e.file || (filePath ? filePath.split(/[/\\]/).pop() : "unnamed_file");
        return {
          ...e,
          id: e.id || `event-${Date.now()}-${Math.random().toString(16).slice(2)}`,
          file: fileName,
          file_name: fileName,
          path: filePath,
          file_path: filePath,
          source_path: sourcePath,
          src_path: sourcePath,
          destination_path: destPath,
          dest_path: destPath,
          type: normType,
          event_type: normType,
          time: formatEventTime(e.timestamp),
          timestamp: e.timestamp || new Date().toISOString(),
        };
      });
      setEventsData(normalizedEvents);
      setMetricsData(mt?.metrics || []);
      setFileDetails(mt?.file_details || {});
      setLocationsData(loc?.locations || []);
      if (meta) {
        setModelMetadata(meta);
      }

      // If prediction is returned from live backend
      if (pred && !pred.error) {
        setPredictionData(pred);
      }
      setError(Boolean(st?.error || ev?.error || mt?.error || loc?.error || pred?.error));
    } catch {
      setError(true);
    }
  };


  useEffect(() => {
    fetchData();
    const interval = window.setInterval(fetchData, 5000);
    const unsub = socketService.subscribe((p: any) => {
      if (!p) return;
      if (p.type === "filesystem_event" || p.event) {
        const e = p.event || p;
        const score = Number(e.risk_score ?? predictionData?.risk_score ?? 0);
        const normType = canonicalEventType(e.event_type || (e.type !== "filesystem_event" ? e.type : null));
        const sourcePath = e.source_path || e.src_path || null;
        const destPath = e.destination_path || e.dest_path || null;
        const filePath = destPath || e.file_path || e.path || sourcePath || "";
        const fileName = e.file_name || e.file || (filePath ? filePath.split(/[/\\]/).pop() : "unnamed_file");
        const evt = {
          ...e,
          id: e.id || `socket-${Date.now()}-${Math.random().toString(16).slice(2)}`,
          file: fileName,
          file_name: fileName,
          path: filePath,
          file_path: filePath,
          source_path: sourcePath,
          src_path: sourcePath,
          destination_path: destPath,
          dest_path: destPath,
          type: normType,
          event_type: normType,
          time: formatEventTime(e.timestamp),
          timestamp: e.timestamp || new Date().toISOString(),
          risk: score >= 70 ? "threat" : score >= 40 ? "suspicious" : "safe",
          risk_score: score,
        };
        setEventsData((prev) => [evt, ...prev.filter((x) => x.id !== evt.id).slice(0, 49)]);
      }
      if (p.type === "prediction") {
        setPredictionData((prev: any) => ({ ...prev, ...p }));
      }
    });


    return () => {
      window.clearInterval(interval);
      unsub();
    };
  }, []);

  // Derive real continuous metrics
  const risk = Number(predictionData?.risk_score ?? stateData?.risk_score ?? 0);
  const confidence = predictionData?.confidence != null ? Number(predictionData.confidence) : 0;
  const classification = predictionData?.classification ?? predictionData?.prediction ?? stateData?.classification ?? "BACKEND_UNAVAILABLE";
  const riskLevel = predictionData?.risk_level ?? stateData?.risk_level ?? (risk >= 70 ? "CRITICAL" : risk >= 40 ? "GUARDED" : "LOW");
  const prob = predictionData?.ransomware_probability;
  const isWatchdogActive = Boolean(stateData?.active ?? false);

  // Threat banner visibility derived strictly from REAL threat status
  const isThreat = (risk >= 70 || riskLevel === "CRITICAL" || (classification && classification !== "SAFE" && classification !== "NORMAL")) && !threatDismissed;

  // Derive stage for rail based on real risk
  const stage = risk >= 70 ? 4 : risk >= 50 ? 3 : risk >= 30 ? 2 : risk >= 15 ? 1 : 0;

  // Prioritize Layer 2 behavioral features from latest prediction evidence
  const latestFeatures =
    predictionData?.evidence?.layer2?.features ??
    predictionData?.layer2?.features ??
    {};

  const effectiveFileDetails = {
    most_common_extension:
      latestFeatures.most_common_extension ??
      fileDetails.most_common_extension ??
      "—",
    unique_files_affected:
      latestFeatures.unique_files_affected ??
      fileDetails.unique_files_affected ??
      null,
    average_entropy:
      latestFeatures.average_entropy ??
      fileDetails.average_entropy ??
      null,
    maximum_entropy:
      latestFeatures.maximum_entropy ??
      fileDetails.maximum_entropy ??
      null,
    average_file_size:
      latestFeatures.average_file_size ??
      fileDetails.average_file_size ??
      null,
    maximum_file_size:
      latestFeatures.maximum_file_size ??
      fileDetails.maximum_file_size ??
      null,
  };

  return (
    <div className="page-wrap dashboard-page instrument-canvas">
      <SignalRail active={stage} />
      <div className="page-intro">
        <div>
          <span className="page-index">01 / OVERVIEW</span>
          <h2>Live system behavior</h2>
          <p>Real Watchdog telemetry, locked ML inference, risk evaluation, and alerts.</p>
        </div>
        <div className="page-context">
          <span>HOST</span>
          <strong>{stateData?.host || "ENDPOINT-01"}</strong>
          {!error && <span className="live-badge">LIVE</span>}
          {error && <span className="error-badge">BACKEND OFFLINE</span>}
          <button onClick={fetchData}>Refresh</button>
        </div>
      </div>

      <ThreatState
        visible={isThreat}
        onDismiss={() => setThreatDismissed(true)}
        risk={risk}
        confidence={confidence}
      />
      <SecurityState
        risk={risk}
        confidence={confidence}
        riskLevel={riskLevel}
        classification={classification}
        watchdogActive={isWatchdogActive}
      />


      <section className="overview-grid" style={{ marginBottom: 16 }}>
        <div className="behavior-panel panel-line" style={{ padding: 18 }}>
          <div className="section-kicker">
            <span className="signal-dot blue" /> Model performance
          </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(4,minmax(0,1fr))",
              gap: 12,
              marginTop: 14,
            }}
          >
            <div>
              <span className="panel-note">Held-out accuracy</span>
              <h2>
                {modelMetadata?.deployed_model?.metrics?.accuracy != null
                  ? `${modelMetadata.deployed_model.metrics.accuracy.toFixed(2)}%`
                  : predictionData?.model_accuracy != null
                    ? `${Number(predictionData.model_accuracy).toFixed(2)}%`
                    : "—"}
              </h2>
            </div>
            <div>
              <span className="panel-note">Live ML probability</span>
              <h2>{prob == null ? "—" : `${(Number(prob) * 100).toFixed(1)}%`}</h2>
            </div>
            <div>
              <span className="panel-note">Risk score</span>
              <h2>{Math.round(risk)}/100</h2>
            </div>
            <div>
              <span className="panel-note">Risk level</span>
              <h2>{riskLevel}</h2>
            </div>
          </div>

          {/* LIVE ML DECISION COMPACT VISUALIZATION */}
          <div
            style={{
              marginTop: 18,
              paddingTop: 14,
              borderTop: "1px solid rgba(255, 255, 255, 0.08)",
            }}
          >
            {(() => {
              const liveProbPct = prob == null ? 0 : Number(prob) * 100;
              const thresholdPct = (modelMetadata?.deployed_model?.threshold ?? 0.69) * 100;
              const isAbove = liveProbPct >= thresholdPct || (classification && classification !== "SAFE" && classification !== "NORMAL");
              const stateColor = isAbove ? "var(--red)" : liveProbPct >= thresholdPct * 0.5 ? "var(--amber)" : "var(--safe)";
              const stateText = isAbove ? "ABOVE THRESHOLD · RANSOMWARE-LIKE" : "BELOW THRESHOLD · SAFE";

              return (
                <div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                    <span style={{ fontSize: "10px", fontFamily: '"IBM Plex Mono", monospace', color: "#8a99a8", textTransform: "uppercase", letterSpacing: "0.04em" }}>
                      Live ML Decision
                    </span>
                    <div style={{ display: "flex", gap: 14, fontSize: "11px", fontFamily: '"IBM Plex Mono", monospace' }}>
                      <span style={{ color: stateColor }}>
                        Probability: <b>{prob == null ? "—" : `${liveProbPct.toFixed(1)}%`}</b>
                      </span>
                      <span style={{ color: "#8a99a8" }}>
                        Threshold: <b>{thresholdPct.toFixed(1)}%</b>
                      </span>
                    </div>
                  </div>

                  {/* Decision Spectrum Bar */}
                  <div
                    style={{
                      position: "relative",
                      height: "8px",
                      background: "rgba(15, 23, 42, 0.8)",
                      border: "1px solid rgba(255, 255, 255, 0.1)",
                      borderRadius: "4px",
                      overflow: "visible",
                      marginTop: 6,
                      marginBottom: 10,
                    }}
                  >
                    {/* Fill up to current probability */}
                    <div
                      style={{
                        position: "absolute",
                        left: 0,
                        top: 0,
                        bottom: 0,
                        width: `${Math.min(Math.max(liveProbPct, 0), 100)}%`,
                        background: stateColor,
                        borderRadius: "3px",
                        opacity: 0.8,
                        transition: "width 0.3s ease",
                      }}
                    />

                    {/* Probability Indicator Marker Dot */}
                    <div
                      style={{
                        position: "absolute",
                        left: `${Math.min(Math.max(liveProbPct, 0), 100)}%`,
                        top: "50%",
                        transform: "translate(-50%, -50%)",
                        width: "12px",
                        height: "12px",
                        borderRadius: "50%",
                        background: stateColor,
                        border: "2px solid #0b1017",
                        boxShadow: `0 0 8px ${stateColor}`,
                        zIndex: 2,
                        transition: "left 0.3s ease",
                      }}
                    />

                    {/* Fixed Threshold Vertical Line Marker */}
                    <div
                      style={{
                        position: "absolute",
                        left: `${Math.min(Math.max(thresholdPct, 0), 100)}%`,
                        top: "-4px",
                        bottom: "-4px",
                        width: "2px",
                        background: "rgba(255, 255, 255, 0.6)",
                        zIndex: 1,
                      }}
                      title={`Decision Threshold: ${thresholdPct.toFixed(1)}%`}
                    />
                  </div>

                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: "10px", fontFamily: '"IBM Plex Mono", monospace' }}>
                    <span style={{ color: "#64748b" }}>0.0% (BENIGN)</span>
                    <span style={{ color: stateColor, fontWeight: 600 }}>
                      {stateText}
                    </span>
                    <span style={{ color: "#64748b" }}>100.0% (THREAT)</span>
                  </div>
                </div>
              );
            })()}
          </div>
        </div>


        <div className="behavior-panel panel-line" style={{ padding: 22 }}>
          <div className="section-kicker">
            <span className="signal-dot amber" /> Important file information
          </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
              columnGap: 28,
              rowGap: 22,
              marginTop: 20,
            }}
          >
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 7,
                minWidth: 0,
              }}
            >
              <span className="panel-note">Most common ext.</span>
              <strong>{effectiveFileDetails.most_common_extension || "—"}</strong>
            </div>
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 7,
                minWidth: 0,
              }}
            >
              <span className="panel-note">Files affected</span>
              <strong>{effectiveFileDetails.unique_files_affected ?? "—"}</strong>
            </div>
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 7,
                minWidth: 0,
              }}
            >
              <span className="panel-note">Avg entropy</span>
              <strong>
                {effectiveFileDetails.average_entropy == null
                  ? "—"
                  : Number(effectiveFileDetails.average_entropy).toFixed(2)}
              </strong>
            </div>
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 7,
                minWidth: 0,
              }}
            >
              <span className="panel-note">Max entropy</span>
              <strong>
                {effectiveFileDetails.maximum_entropy == null
                  ? "—"
                  : Number(effectiveFileDetails.maximum_entropy).toFixed(2)}
              </strong>
            </div>
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 7,
                minWidth: 0,
              }}
            >
              <span className="panel-note">Avg size</span>
              <strong>
                {effectiveFileDetails.average_file_size == null
                  ? "—"
                  : `${Math.round(Number(effectiveFileDetails.average_file_size)).toLocaleString()} B`}
              </strong>
            </div>
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 7,
                minWidth: 0,
              }}
            >
              <span className="panel-note">Max size</span>
              <strong>
                {effectiveFileDetails.maximum_file_size == null
                  ? "—"
                  : `${Math.round(Number(effectiveFileDetails.maximum_file_size)).toLocaleString()} B`}
              </strong>
            </div>
          </div>
        </div>
      </section>


      <div className="overview-grid">
        <LiveEventStream events={eventsData.slice(0, 15)} />
        <BehaviorProfile
          metrics={metricsData}
          risk={risk}
          features={latestFeatures}
          riskLevel={riskLevel}
        />
      </div>

      <div className="overview-grid lower">
        <MLInference risk={risk} confidence={confidence || 0} prediction={predictionData} />
        <LocationActivity locations={locationsData} />
      </div>

      <DetectionTimeline
        stage={stage}
        isSimulation={false}
        prediction={predictionData}
        eventCount={eventsData.length}
      />

      {(predictionData?.ransomware_type || predictionData?.triage?.ransomware_type) && (
        <div
          className="panel"
          style={{
            marginTop: "16px",
            padding: "16px 20px",
            border: "1px solid rgba(242, 118, 118, 0.35)",
            background: "rgba(242, 118, 118, 0.06)",
            display: "grid",
            gap: "10px",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
            <strong style={{ fontSize: "12px", letterSpacing: "0.06em", textTransform: "uppercase" }}>
              Threat Classification & Response Rulebook
            </strong>
            <span
              style={{
                padding: "3px 10px",
                fontSize: "11px",
                fontWeight: 600,
                background: "rgba(242, 118, 118, 0.18)",
                border: "1px solid rgba(242, 118, 118, 0.5)",
                color: "var(--red)",
              }}
            >
              {predictionData?.ransomware_type || predictionData?.triage?.ransomware_type}
            </span>
          </div>
          {((predictionData?.matched_indicators || predictionData?.triage?.matched_indicators || []).length > 0) && (
            <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "12px", color: "#cbd5e1" }}>
              {(predictionData?.matched_indicators || predictionData?.triage?.matched_indicators || []).map((ind: string, i: number) => (
                <li key={i}>{ind}</li>
              ))}
            </ul>
          )}
          {predictionData?.rulebook?.phases && (
            <details>
              <summary style={{ cursor: "pointer", fontSize: "12px", color: "var(--blue)" }}>
                View 4-Phase Response Rulebook
              </summary>
              <div style={{ display: "grid", gap: "8px", marginTop: "8px", fontSize: "12px" }}>
                {Object.entries(predictionData.rulebook.phases as Record<string, Array<{ id: string; step: string }>>).map(([phase, steps]) => (
                  <div key={phase}>
                    <strong style={{ color: "var(--blue)" }}>{phase}:</strong>{" "}
                    {steps.map((s) => s.step).join(" → ")}
                  </div>
                ))}
              </div>
            </details>
          )}
        </div>
      )}

    </div>
  );
}
