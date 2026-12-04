import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Bot,
  CheckCircle2,
  FileText,
  FolderSearch,
  HeartPulse,
  LayoutDashboard,
  RefreshCw,
  Settings as SettingsIcon,
  ShieldAlert,
  WifiOff,
} from "lucide-react";
import { API_BASE_URL } from "../services/api";
import { socketService } from "../services/socketService";

type NavSection =
  | "Overview"
  | "Incidents"
  | "Reports & Analytics"
  | "AI Assistant"
  | "System Health"
  | "Settings";

type StageKey = "03" | "04" | "05" | "06" | "07" | "08";

const STAGES: { key: StageKey; label: string }[] = [
  { key: "03", label: "03 — Investigation" },
  { key: "04", label: "04 — Runbook" },
  { key: "05", label: "05 — Approval" },
  { key: "06", label: "06 — Persistence" },
  { key: "07", label: "07 — Verification" },
  { key: "08", label: "08 — Reporting" },
];

const SUGGESTED_QUESTIONS = [
  "Summarize this incident.",
  "Explain the investigation findings.",
  "What evidence is associated with this incident?",
  "Explain the current incident status.",
  "Summarize the verification outcome.",
];

export default function SocConsole() {
  const [nav, setNav] = useState<NavSection>("Overview");
  const [stage, setStage] = useState<StageKey>("03");
  const [incidents, setIncidents] = useState<any[]>([]);
  const [pendingActions, setPendingActions] = useState<any[]>([]);
  const [health, setHealth] = useState<any>(null);
  const [selectedId, setSelectedId] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [lastSync, setLastSync] = useState<string | null>(null);
  const [socketConnected, setSocketConnected] = useState<boolean>(false);
  const [reportFilter, setReportFilter] = useState<string>("");
  const [chatInput, setChatInput] = useState<string>("");
  const [chatHistory, setChatHistory] = useState<{ role: string; text: string }[]>([]);
  const [chatBusy, setChatBusy] = useState<boolean>(false);
  const [actionBusy, setActionBusy] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [hRes, iRes, pRes] = await Promise.all([
        fetch(`${API_BASE_URL}/health`),
        fetch(`${API_BASE_URL}/incidents`),
        fetch(`${API_BASE_URL}/responses/pending`),
      ]);
      if (!hRes.ok || !iRes.ok) {
        throw new Error(`Backend HTTP ${!hRes.ok ? hRes.status : iRes.status}`);
      }
      const hJson = await hRes.json();
      const iJson = await iRes.json();
      const pJson = pRes.ok ? await pRes.json() : { pending: [] };
      const list = iJson.incidents || [];
      setHealth(hJson);
      setIncidents(list);
      setPendingActions(pJson.pending || pJson.actions || []);
      if (list.length > 0 && !selectedId) {
        setSelectedId(list[0].incident_id || list[0].id || "");
      }
      setError(null);
      setLastSync(new Date().toISOString());
    } catch (err: any) {
      setError(err?.message || "Backend unavailable");
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  useEffect(() => {
    loadAll();
    socketService.connect();
    const unsub = socketService.subscribe((msg: any) => {
      if (msg?.type === "status_change") {
        setSocketConnected(Boolean(msg?.connected));
      } else if (msg?.type === "threat_alert" || msg?.type === "prediction") {
        loadAll();
      }
    });
    return () => {
      unsub();
    };
  }, [loadAll]);

  const selected = useMemo(
    () => incidents.find((i) => (i.incident_id || i.id) === selectedId) || incidents[0] || null,
    [incidents, selectedId]
  );

  const activeCount = incidents.filter((i) => i.status !== "CLOSED").length;
  const criticalCount = incidents.filter((i) => String(i.severity).toLowerCase() === "critical").length;
  const resolvedCount = incidents.filter((i) =>
    ["RESOLVED", "VERIFIED_RESOLVED", "CLOSED"].includes(String(i.status).toUpperCase())
  ).length;

  async function handleAction(actionId: string, op: "approve" | "reject" | "execute") {
    setActionBusy(actionId);
    try {
      const body =
        op === "approve"
          ? { approver: "soc-analyst", comment: "Approved via SOC Console" }
          : op === "reject"
            ? { approver: "soc-analyst", reason: "Rejected via SOC Console" }
            : { dry_run: true };
      const res = await fetch(`${API_BASE_URL}/responses/${actionId}/${op}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(`Action ${op} failed: HTTP ${res.status}`);
      await loadAll();
    } catch (err: any) {
      setError(err?.message || "Action failed");
    } finally {
      setActionBusy(null);
    }
  }

  async function sendChat(question: string) {
    if (!selected || !question.trim()) return;
    const incId = selected.incident_id || selected.id;
    setChatBusy(true);
    setChatHistory((prev) => [...prev, { role: "analyst", text: question }]);
    setChatInput("");
    try {
      const res = await fetch(`${API_BASE_URL}/incidents/${incId}/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question }),
      });
      const data = await res.json();
      setChatHistory((prev) => [
        ...prev,
        { role: "assistant", text: data.answer || data.error || "No response" },
      ]);
    } catch (err: any) {
      setChatHistory((prev) => [...prev, { role: "assistant", text: `Error: ${err?.message}` }]);
    } finally {
      setChatBusy(false);
    }
  }

  const cardStyle: React.CSSProperties = {
    background: "#0C1116",
    border: "1px solid #222B33",
    borderRadius: "4px",
    padding: "16px",
  };

  const monoStyle: React.CSSProperties = {
    fontFamily: "'JetBrains Mono', monospace",
  };

  return (
    <div
      style={{
        display: "flex",
        minHeight: "100vh",
        background: "#101519",
        color: "#E5E7EB",
        fontFamily: "'Inter', sans-serif",
        fontSize: "13px",
      }}
    >
      {/* Sidebar */}
      <aside
        style={{
          width: "220px",
          background: "#0B0D10",
          borderRight: "1px solid #222B33",
          padding: "16px 12px",
          display: "flex",
          flexDirection: "column",
          gap: "20px",
        }}
      >
        <div>
          <div style={{ ...monoStyle, fontSize: "11px", color: "#527BAE", letterSpacing: "1.5px" }}>
            ARGUS SOC
          </div>
          <div style={{ fontSize: "15px", fontWeight: 600, marginTop: "4px" }}>Incident Console</div>
        </div>

        <nav style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
          <div style={{ ...monoStyle, fontSize: "10px", color: "#56616C", padding: "4px 8px" }}>
            WORKSPACE
          </div>
          {(
            [
              ["Overview", LayoutDashboard],
              ["Incidents", ShieldAlert],
              ["Reports & Analytics", FileText],
              ["AI Assistant", Bot],
            ] as [NavSection, any][]
          ).map(([label, Icon]) => (
            <button
              key={label}
              onClick={() => setNav(label)}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "8px",
                padding: "8px 10px",
                borderRadius: "4px",
                background: nav === label ? "#151B21" : "transparent",
                color: nav === label ? "#E5E7EB" : "#89929C",
                border: nav === label ? "1px solid #222B33" : "1px solid transparent",
                textAlign: "left",
              }}
            >
              <Icon size={15} />
              <span>{label}</span>
            </button>
          ))}

          <div style={{ ...monoStyle, fontSize: "10px", color: "#56616C", padding: "12px 8px 4px" }}>
            SYSTEM
          </div>
          {(
            [
              ["System Health", HeartPulse],
              ["Settings", SettingsIcon],
            ] as [NavSection, any][]
          ).map(([label, Icon]) => (
            <button
              key={label}
              onClick={() => setNav(label)}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "8px",
                padding: "8px 10px",
                borderRadius: "4px",
                background: nav === label ? "#151B21" : "transparent",
                color: nav === label ? "#E5E7EB" : "#89929C",
                border: nav === label ? "1px solid #222B33" : "1px solid transparent",
                textAlign: "left",
              }}
            >
              <Icon size={15} />
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <div style={{ marginTop: "auto", fontSize: "11px", color: "#89929C", ...monoStyle }}>
          <div>{error ? "BACKEND: DISCONNECTED" : "BACKEND: CONNECTED"}</div>
          <div style={{ color: "#56616C", marginTop: "4px" }}>
            {lastSync ? `SYNC: ${lastSync.slice(11, 19)}Z` : "SYNC: —"}
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main style={{ flex: 1, padding: "24px", overflowY: "auto" }}>
        <header
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: "20px",
          }}
        >
          <div>
            <h1 style={{ fontSize: "26px", fontWeight: 500, margin: 0 }}>{nav}</h1>
            <div style={{ color: "#89929C", fontSize: "12px", marginTop: "4px" }}>
              Authoritative backend state · Stages 03–08
            </div>
          </div>
          <button
            onClick={loadAll}
            disabled={loading}
            style={{
              display: "flex",
              alignItems: "center",
              gap: "6px",
              padding: "6px 12px",
              background: "#151B21",
              border: "1px solid #222B33",
              borderRadius: "4px",
              color: "#E5E7EB",
            }}
          >
            <RefreshCw size={14} />
            <span>{loading ? "Syncing..." : "Refresh"}</span>
          </button>
        </header>

        {error && (
          <div
            style={{
              ...cardStyle,
              borderColor: "#B85C5C",
              marginBottom: "16px",
              display: "flex",
              alignItems: "center",
              gap: "10px",
              color: "#E5E7EB",
            }}
          >
            <WifiOff size={16} color="#B85C5C" />
            <span>Data unavailable: {error}</span>
          </div>
        )}

        {nav === "Overview" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: "12px" }}>
              {[
                ["ACTIVE INCIDENTS", error ? "Unavailable" : activeCount, "#E5E7EB"],
                ["CRITICAL", error ? "Unavailable" : criticalCount, "#B85C5C"],
                ["PENDING APPROVALS", error ? "Unavailable" : pendingActions.length, "#BE944E"],
                ["VERIFIED RESOLVED", error ? "Unavailable" : resolvedCount, "#3B9875"],
              ].map(([label, val, color]) => (
                <div key={String(label)} style={cardStyle}>
                  <div style={{ ...monoStyle, fontSize: "10px", color: "#89929C" }}>{label}</div>
                  <div style={{ ...monoStyle, fontSize: "24px", marginTop: "6px", color: String(color) }}>
                    {val}
                  </div>
                </div>
              ))}
            </div>

            <div style={cardStyle}>
              <div style={{ fontSize: "14px", fontWeight: 500, marginBottom: "12px" }}>
                Recent Incoming Tickets
              </div>
              {incidents.length === 0 ? (
                <div style={{ color: "#89929C" }}>
                  {error ? "Unavailable while backend is disconnected." : "No incidents recorded."}
                </div>
              ) : (
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "12px" }}>
                  <thead>
                    <tr style={{ color: "#89929C", textAlign: "left", borderBottom: "1px solid #222B33" }}>
                      <th style={{ padding: "8px 4px" }}>INCIDENT ID</th>
                      <th style={{ padding: "8px 4px" }}>SOURCE</th>
                      <th style={{ padding: "8px 4px" }}>SEVERITY</th>
                      <th style={{ padding: "8px 4px" }}>STATUS</th>
                      <th style={{ padding: "8px 4px" }}>UPDATED</th>
                    </tr>
                  </thead>
                  <tbody>
                    {incidents.slice(0, 10).map((inc) => {
                      const id = inc.incident_id || inc.id;
                      return (
                        <tr
                          key={id}
                          onClick={() => {
                            setSelectedId(id);
                            setNav("Incidents");
                          }}
                          style={{ borderBottom: "1px solid #222B33", cursor: "pointer" }}
                        >
                          <td style={{ padding: "8px 4px", ...monoStyle, color: "#527BAE" }}>{id}</td>
                          <td style={{ padding: "8px 4px" }}>{inc.source || "watchdog"}</td>
                          <td style={{ padding: "8px 4px", ...monoStyle }}>{String(inc.severity || "medium").toUpperCase()}</td>
                          <td style={{ padding: "8px 4px", ...monoStyle }}>{inc.status}</td>
                          <td style={{ padding: "8px 4px", ...monoStyle, color: "#89929C" }}>
                            {inc.updated_at || inc.created_at || "—"}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        )}

        {nav === "Incidents" && (
          <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
            <div style={{ ...cardStyle, display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
              <div>
                <div style={{ ...monoStyle, fontSize: "11px", color: "#89929C" }}>ACTIVE CASE</div>
                <div style={{ ...monoStyle, fontSize: "18px", marginTop: "2px" }}>
                  {selected ? selected.incident_id || selected.id : "No incident selected"}
                </div>
              </div>
              <select
                value={selectedId}
                onChange={(e) => setSelectedId(e.target.value)}
                style={{
                  background: "#151B21",
                  border: "1px solid #222B33",
                  borderRadius: "4px",
                  padding: "6px 10px",
                  color: "#E5E7EB",
                  ...monoStyle,
                }}
              >
                {incidents.map((i) => {
                  const id = i.incident_id || i.id;
                  return (
                    <option key={id} value={id}>
                      {id} ({i.status})
                    </option>
                  );
                })}
              </select>
            </div>

            {/* Horizontal Stage Stepper */}
            <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
              {STAGES.map((s) => (
                <button
                  key={s.key}
                  onClick={() => setStage(s.key)}
                  style={{
                    padding: "8px 12px",
                    borderRadius: "4px",
                    background: stage === s.key ? "#151B21" : "#0C1116",
                    border: stage === s.key ? "1px solid #527BAE" : "1px solid #222B33",
                    color: stage === s.key ? "#E5E7EB" : "#89929C",
                    ...monoStyle,
                    fontSize: "11px",
                  }}
                >
                  {s.label}
                </button>
              ))}
            </div>

            {selected && (
              <div style={cardStyle}>
                {stage === "03" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                    <div style={{ fontWeight: 500 }}>Stage 03 — Investigation Engine</div>
                    <div style={{ color: "#89929C" }}>
                      Classification: <span style={{ color: "#E5E7EB", ...monoStyle }}>{selected.ransomware_type || selected.investigation_summary?.verdict || "Pending"}</span>
                    </div>
                    <div style={{ color: "#89929C" }}>
                      Confidence: <span style={{ color: "#E5E7EB", ...monoStyle }}>{selected.confidence ?? "—"}</span>
                    </div>
                    <pre style={{ ...monoStyle, fontSize: "11px", background: "#151B21", padding: "12px", borderRadius: "4px", overflowX: "auto" }}>
                      {JSON.stringify(selected.investigation_summary || {}, null, 2)}
                    </pre>
                  </div>
                )}

                {stage === "04" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                    <div style={{ fontWeight: 500 }}>Stage 04 — Runbook Engine (Read-Only)</div>
                    <pre style={{ ...monoStyle, fontSize: "11px", background: "#151B21", padding: "12px", borderRadius: "4px", overflowX: "auto" }}>
                      {JSON.stringify(selected.runbook_execution || { status: "No runbook executed yet" }, null, 2)}
                    </pre>
                  </div>
                )}

                {stage === "05" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                    <div style={{ fontWeight: 500 }}>Stage 05 — Human Approval & Dry-Run Response</div>
                    {pendingActions.length === 0 ? (
                      <div style={{ color: "#89929C" }}>No pending approval requests.</div>
                    ) : (
                      pendingActions.map((act) => {
                        const aid = act.action_id || act.id;
                        return (
                          <div
                            key={aid}
                            style={{
                              background: "#151B21",
                              border: "1px solid #222B33",
                              borderRadius: "4px",
                              padding: "12px",
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              gap: "12px",
                            }}
                          >
                            <div>
                              <div style={{ ...monoStyle, fontSize: "12px" }}>{act.action_type} → {act.target}</div>
                              <div style={{ color: "#89929C", fontSize: "11px", marginTop: "4px" }}>
                                Status: {act.status} · dry_run: {String(act.dry_run ?? true)}
                              </div>
                            </div>
                            <div style={{ display: "flex", gap: "6px" }}>
                              <button
                                disabled={actionBusy === aid}
                                onClick={() => handleAction(aid, "approve")}
                                style={{ padding: "6px 10px", background: "#3B9875", borderRadius: "4px", color: "#fff" }}
                              >
                                Approve
                              </button>
                              <button
                                disabled={actionBusy === aid}
                                onClick={() => handleAction(aid, "reject")}
                                style={{ padding: "6px 10px", background: "#B85C5C", borderRadius: "4px", color: "#fff" }}
                              >
                                Reject
                              </button>
                              <button
                                disabled={actionBusy === aid}
                                onClick={() => handleAction(aid, "execute")}
                                style={{ padding: "6px 10px", background: "#527BAE", borderRadius: "4px", color: "#fff" }}
                              >
                                Execute (Dry-Run)
                              </button>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                )}

                {stage === "06" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                    <div style={{ fontWeight: 500 }}>Stage 06 — Incident Persistence</div>
                    <div style={{ color: "#89929C" }}>
                      Backend: <span style={{ color: selected.durable ? "#3B9875" : "#BE944E", ...monoStyle }}>
                        {selected.persistence_backend || (selected.durable ? "durable" : "memory_fallback")}
                      </span>
                    </div>
                    <div style={{ color: "#89929C" }}>Evidence Version: <span style={monoStyle}>{selected.evidence_version ?? 1}</span></div>
                    <div style={{ color: "#89929C" }}>Created: <span style={monoStyle}>{selected.created_at}</span></div>
                    <div style={{ color: "#89929C" }}>Updated: <span style={monoStyle}>{selected.updated_at}</span></div>
                  </div>
                )}

                {stage === "07" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                    <div style={{ fontWeight: 500 }}>Stage 07 — Resolution Verification</div>
                    <pre style={{ ...monoStyle, fontSize: "11px", background: "#151B21", padding: "12px", borderRadius: "4px" }}>
                      {JSON.stringify(selected.verification_result || { status: "INCONCLUSIVE", note: "Awaiting endpoint verification" }, null, 2)}
                    </pre>
                  </div>
                )}

                {stage === "08" && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                    <div style={{ fontWeight: 500 }}>Stage 08 — Reporting Engine</div>
                    <a
                      href={`${API_BASE_URL}/incidents/${selected.incident_id || selected.id}/pdf`}
                      target="_blank"
                      rel="noreferrer"
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "6px",
                        width: "fit-content",
                        padding: "8px 12px",
                        background: "#527BAE",
                        borderRadius: "4px",
                        color: "#fff",
                        textDecoration: "none",
                      }}
                    >
                      <FileText size={14} />
                      <span>Download Incident PDF</span>
                    </a>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {nav === "Reports & Analytics" && (
          <div style={cardStyle}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "12px" }}>
              <div style={{ fontWeight: 500 }}>Incident Report Archive</div>
              <input
                value={reportFilter}
                onChange={(e) => setReportFilter(e.target.value)}
                placeholder="Filter by incident ID or status..."
                style={{
                  background: "#151B21",
                  border: "1px solid #222B33",
                  borderRadius: "4px",
                  padding: "6px 10px",
                  color: "#E5E7EB",
                }}
              />
            </div>
            {incidents
              .filter((i) =>
                `${i.incident_id || i.id} ${i.status} ${i.severity}`
                  .toLowerCase()
                  .includes(reportFilter.toLowerCase())
              )
              .map((i) => {
                const id = i.incident_id || i.id;
                return (
                  <div
                    key={id}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      padding: "10px 0",
                      borderBottom: "1px solid #222B33",
                    }}
                  >
                    <span style={monoStyle}>{id} · {i.status} · {String(i.severity).toUpperCase()}</span>
                    <a
                      href={`${API_BASE_URL}/incidents/${id}/pdf`}
                      target="_blank"
                      rel="noreferrer"
                      style={{ color: "#527BAE", textDecoration: "none" }}
                    >
                      PDF
                    </a>
                  </div>
                );
              })}
          </div>
        )}

        {nav === "AI Assistant" && (
          <div style={{ ...cardStyle, display: "flex", flexDirection: "column", gap: "12px" }}>
            <div style={{ color: "#89929C", fontSize: "12px" }}>
              Read-only advisory chatbot (cannot alter classifications, approvals, or execution).
            </div>
            <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
              {SUGGESTED_QUESTIONS.map((q) => (
                <button
                  key={q}
                  onClick={() => sendChat(q)}
                  disabled={chatBusy || !selected}
                  style={{
                    padding: "5px 10px",
                    background: "#151B21",
                    border: "1px solid #222B33",
                    borderRadius: "4px",
                    color: "#89929C",
                    fontSize: "11px",
                  }}
                >
                  {q}
                </button>
              ))}
            </div>
            <div style={{ background: "#151B21", padding: "12px", borderRadius: "4px", minHeight: "180px", display: "flex", flexDirection: "column", gap: "8px" }}>
              {chatHistory.length === 0 ? (
                <div style={{ color: "#56616C" }}>Select an incident and ask a question.</div>
              ) : (
                chatHistory.map((m, idx) => (
                  <div key={idx} style={{ color: m.role === "analyst" ? "#527BAE" : "#E5E7EB" }}>
                    <strong style={monoStyle}>{m.role.toUpperCase()}:</strong> {m.text}
                  </div>
                ))
              )}
            </div>
            <div style={{ display: "flex", gap: "8px" }}>
              <input
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && sendChat(chatInput)}
                placeholder="Ask about the selected incident..."
                style={{
                  flex: 1,
                  background: "#151B21",
                  border: "1px solid #222B33",
                  borderRadius: "4px",
                  padding: "8px 10px",
                  color: "#E5E7EB",
                }}
              />
              <button
                onClick={() => sendChat(chatInput)}
                disabled={chatBusy || !selected}
                style={{ padding: "8px 14px", background: "#527BAE", borderRadius: "4px", color: "#fff" }}
              >
                Send
              </button>
            </div>
          </div>
        )}

        {nav === "System Health" && (
          <div style={cardStyle}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: "12px" }}>
              {[
                ["Flask Backend", health?.status === "ok" ? "Connected" : "Unavailable"],
                ["Socket.IO", socketConnected ? "Connected" : "Disconnected"],
                ["ML Model", health?.model ? `${health.model} (${health.model_version || "1.0.0"})` : "Unavailable"],
                ["Threshold / Features", health ? `${health.threshold} / ${health.feature_count}` : "—"],
              ].map(([k, v]) => (
                <div key={String(k)} style={{ background: "#151B21", padding: "12px", borderRadius: "4px", border: "1px solid #222B33" }}>
                  <div style={{ ...monoStyle, fontSize: "10px", color: "#89929C" }}>{k}</div>
                  <div style={{ ...monoStyle, fontSize: "14px", marginTop: "4px" }}>{v}</div>
                </div>
              ))}
            </div>
          </div>
        )}

        {nav === "Settings" && (
          <div style={cardStyle}>
            <div style={{ fontWeight: 500, marginBottom: "8px" }}>Deployment & API Configuration</div>
            <div style={{ color: "#89929C", ...monoStyle, fontSize: "12px" }}>
              API_BASE_URL: {API_BASE_URL}
            </div>
            <div style={{ color: "#89929C", ...monoStyle, fontSize: "12px", marginTop: "6px" }}>
              Mode: Read-only Analyst SOC Console (dry_run=true enforced)
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
