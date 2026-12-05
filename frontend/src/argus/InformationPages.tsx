import React, { useCallback, useEffect, useState } from "react";
import { API_BASE_URL } from "../services/api";

export function InformationPages({ page }: { page: "Triage" | "Incident Investigation" | "AI Analysis" }) {
  const [triage, setTriage] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string>(() => localStorage.getItem("argus.info.selectedId") || "");
  const [incidentData, setIncidentData] = useState<any>(null);
  const [analysisData, setAnalysisData] = useState<any>(null);
  const [metrics, setMetrics] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);

  const selectIncident = (id: string) => {
    setSelectedId(id);
    localStorage.setItem("argus.info.selectedId", id);
  };

  const loadTriageAndMetrics = useCallback(async () => {
    try {
      const [tRes, mRes] = await Promise.all([
        fetch(`${API_BASE_URL}/info/triage`),
        fetch(`${API_BASE_URL}/info/device-metrics`),
      ]);
      if (!tRes.ok) throw new Error(`Triage HTTP ${tRes.status}`);
      const tJson = await tRes.json();
      const list = tJson.triage || [];
      setTriage(list);
      if (list.length > 0 && !selectedId) {
        selectIncident(list[0].incident_id);
      }
      if (mRes.ok) {
        const mJson = await mRes.json();
        setMetrics(mJson.device_metrics || []);
      }
      setError(null);
    } catch (err: any) {
      setError(err?.message || "Failed to load information data");
    }
  }, [selectedId]);

  useEffect(() => {
    loadTriageAndMetrics();
    const timer = window.setInterval(loadTriageAndMetrics, 10000);
    return () => window.clearInterval(timer);
  }, [loadTriageAndMetrics]);

  useEffect(() => {
    if (!selectedId) return;
    let cancelled = false;
    (async () => {
      try {
        const [iRes, aRes] = await Promise.all([
          fetch(`${API_BASE_URL}/info/incident/${encodeURIComponent(selectedId)}`),
          fetch(`${API_BASE_URL}/info/analysis/${encodeURIComponent(selectedId)}`),
        ]);
        if (!cancelled) {
          if (iRes.ok) setIncidentData(await iRes.json());
          if (aRes.ok) setAnalysisData(await aRes.json());
        }
      } catch {
        // handled by top-level error
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <div className="panel" style={{ padding: "14px", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <strong className="mono">{page.toUpperCase()}</strong>
          <div style={{ color: "var(--muted)", fontSize: "12px" }}>
            {error ? `Error: ${error}` : `Live Supabase data · ${triage.length} incidents`}
          </div>
        </div>
        <select
          value={selectedId}
          onChange={(e) => selectIncident(e.target.value)}
          className="mono"
          style={{ background: "var(--surface2)", border: "1px solid var(--line)", borderRadius: "4px", padding: "6px 10px" }}
        >
          {triage.map((t) => (
            <option key={t.incident_id} value={t.incident_id}>
              {t.incident_id} ({t.priority} · {t.severity?.toUpperCase()})
            </option>
          ))}
        </select>
      </div>

      {page === "Triage" && (
        <div className="panel" style={{ padding: "14px" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12px" }}>
            <thead>
              <tr style={{ color: "var(--muted)", textAlign: "left", borderBottom: "1px solid var(--line)" }}>
                <th style={{ padding: "8px 4px" }}>INCIDENT</th>
                <th style={{ padding: "8px 4px" }}>PRIORITY</th>
                <th style={{ padding: "8px 4px" }}>SEVERITY</th>
                <th style={{ padding: "8px 4px" }}>CLASSIFICATION</th>
                <th style={{ padding: "8px 4px" }}>ENDPOINT</th>
                <th style={{ padding: "8px 4px" }}>RECOMMENDATION</th>
              </tr>
            </thead>
            <tbody>
              {triage.map((t) => (
                <tr
                  key={t.incident_id}
                  onClick={() => selectIncident(t.incident_id)}
                  style={{ borderBottom: "1px solid var(--line)", cursor: "pointer", background: t.incident_id === selectedId ? "var(--surface2)" : "transparent" }}
                >
                  <td className="mono" style={{ padding: "8px 4px", color: "var(--accent)" }}>{t.incident_id}</td>
                  <td className="mono" style={{ padding: "8px 4px" }}>{t.priority}</td>
                  <td className="mono" style={{ padding: "8px 4px" }}>{String(t.severity).toUpperCase()}</td>
                  <td className="mono" style={{ padding: "8px 4px" }}>{t.classification || "Unclassified"}</td>
                  <td className="mono" style={{ padding: "8px 4px" }}>{t.host || "—"}</td>
                  <td style={{ padding: "8px 4px", color: "var(--muted)" }}>{t.triage_recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {page === "Incident Investigation" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          <div className="panel" style={{ padding: "14px" }}>
            <div style={{ fontWeight: 500, marginBottom: "8px" }}>Live Endpoint Resource Telemetry (device_metrics · 10s refresh)</div>
            {metrics.length === 0 ? (
              <div style={{ color: "var(--muted)" }}>No device_metrics rows available.</div>
            ) : (
              metrics.map((m) => (
                <div key={m.device_id} className="mono" style={{ fontSize: "12px", padding: "6px 0", borderBottom: "1px solid var(--line)" }}>
                  {m.device_id} · CPU: {m.cpu_percent ?? "—"}% · RAM: {m.ram_percent ?? "—"}% · Disk: {m.disk_percent ?? "—"}% ·{" "}
                  <span style={{ color: m.stale ? "var(--risk-critical)" : "var(--risk-low)" }}>
                    {m.stale ? `STALE (${m.age_seconds ?? "?"}s)` : "LIVE"}
                  </span>
                </div>
              ))
            )}
          </div>
          <div className="panel" style={{ padding: "14px" }}>
            <div style={{ fontWeight: 500, marginBottom: "8px" }}>Correlated Evidence & Investigation ({selectedId || "—"})</div>
            <pre className="mono" style={{ fontSize: "11px", overflowX: "auto", background: "var(--surface2)", padding: "10px", borderRadius: "4px" }}>
              {JSON.stringify(incidentData || { status: "Loading..." }, null, 2)}
            </pre>
          </div>
        </div>
      )}

      {page === "AI Analysis" && (
        <div className="panel" style={{ padding: "14px" }}>
          <div style={{ fontWeight: 500, marginBottom: "8px" }}>AI Analysis & Defensive Recommendations ({selectedId || "—"})</div>
          <pre className="mono" style={{ fontSize: "11px", overflowX: "auto", background: "var(--surface2)", padding: "10px", borderRadius: "4px" }}>
            {JSON.stringify(analysisData || { status: "Loading..." }, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}
