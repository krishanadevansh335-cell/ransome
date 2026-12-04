import type {
  EvidenceEvent,
  Incident,
  SecurityAdapter,
  Severity,
  Snapshot,
  Stage,
} from "../argus/contracts";
import { API_BASE_URL } from "./api";
import { socketService } from "./socketService";

function mapSeverity(raw?: string | number | null): Severity {
  if (typeof raw === "number") {
    if (raw >= 75) return "CRITICAL";
    if (raw >= 50) return "HIGH";
    if (raw >= 25) return "GUARDED";
    return "LOW";
  }
  const s = String(raw || "").toUpperCase();
  if (s === "CRITICAL") return "CRITICAL";
  if (s === "HIGH" || s === "ALERT") return "HIGH";
  if (s === "GUARDED" || s === "MEDIUM" || s === "WARNING") return "GUARDED";
  return "LOW";
}

function mapStage(raw?: string | null): Stage {
  const s = String(raw || "").toUpperCase();
  if (s === "VERIFIED_RESOLVED" || s === "RESOLVED" || s === "CLOSED") return "Resolved";
  if (s === "AWAITING_APPROVAL") return "Awaiting approval";
  if (s === "CONTAINED") return "In response";
  if (s === "INVESTIGATING") return "Investigating";
  return "Open";
}

async function fetchJson(path: string, signal?: AbortSignal): Promise<any> {
  const res = await fetch(`${API_BASE_URL}${path}`, { signal });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export function createArgusAdapter(): SecurityAdapter {
  let latestReportId = "rpt-2026-001";

  const read = async (signal: AbortSignal): Promise<Snapshot> => {
    const [stateRes, eventsRes, predRes, incRes] = await Promise.allSettled([
      fetchJson("/monitoring/state", signal),
      fetchJson("/monitoring/events?limit=50", signal),
      fetchJson("/predictions/latest", signal),
      fetchJson("/incidents", signal),
    ]);

    const state = stateRes.status === "fulfilled" ? stateRes.value : null;
    const pred = predRes.status === "fulfilled" ? predRes.value : null;
    const incData = incRes.status === "fulfilled" ? incRes.value : null;

    if (!state && !pred && !incData) {
      throw new Error("Backend unavailable: all core API requests failed");
    }

    const rawEvents: any[] =
      eventsRes.status === "fulfilled" ? eventsRes.value?.events || [] : [];
    const rawIncidents: any[] = incData?.incidents || [];

    const riskScore = Number(pred?.risk_score ?? state?.risk_score ?? 0);
    const riskLevel = mapSeverity(pred?.risk_level ?? state?.risk_level ?? riskScore);
    const prob = Number(pred?.ransomware_probability ?? 0);

    const events: EvidenceEvent[] = rawEvents.slice(0, 40).map((ev, idx) => ({
      id: String(ev.id ?? idx),
      timestamp: ev.timestamp || new Date().toISOString(),
      source: "Filesystem",
      description: `${ev.event_type || "event"}: ${ev.file_name || ev.file_path || "file"}`,
      severity: mapSeverity(ev.risk_score),
      incident: null,
      detail: ev.file_path || "",
    }));

    const incidents: Incident[] = rawIncidents.map((inc) => ({
      id: inc.incident_id,
      name: inc.ransomware_type || inc.investigation_summary?.verdict || "Ransomware Incident",
      stage: mapStage(inc.status),
      severity: mapSeverity(inc.severity),
      endpoint: (inc.affected_endpoints && inc.affected_endpoints[0]) || "local-endpoint",
      note: inc.investigation_summary?.attack_chain_summary || `Confidence: ${Math.round(Number(inc.confidence || 0) * 100)}%`,
    }));

    return {
      monitoring: {
        running: Boolean(state?.active ?? state?.monitoring_enabled),
        directory: state?.monitored_directory || "",
        windowProgress: 100,
        durationSeconds: 30,
        sensorStatus: state?.active ? "Active" : "Standby",
      },
      investigation: {
        state: incidents.length > 0 ? "Completed" : "Idle",
        finding: pred?.triage?.ransomware_type
          ? `${pred.triage.ransomware_type} (${pred.classification || "SAFE"})`
          : pred?.classification || "No active threat",
        references: pred?.matched_indicators || [],
      },
      endpoint: state?.monitored_directory || "Local Endpoint",
      risk: {
        score: riskScore,
        classification: riskLevel,
        probability: prob,
        filesystem: `${rawEvents.length} events`,
        system: pred?.evidence?.layer6a?.vssadmin_detected ? "VSS Alert" : "Normal",
        honeypot: pred?.evidence?.layer6b?.honeypot_activity_detected ? "Triggered" : "Clear",
      },
      events: events.map((ev) => ({
        ...ev,
        incident: ev.incident ?? (incidents.length > 0 ? incidents[0].id : null),
      })),
      incidents,
      counts: {
        events: rawEvents.length,
        suspicious: events.filter((e) => e.severity !== "LOW").length,
        endpoints: 1,
        investigations: incidents.length,
      },
      asOf: new Date().toISOString(),
    };
  };

  return {
    read,
    subscribe(update, onDisconnect) {
      socketService.connect();
      const triggerRefresh = () => {
        const ctrl = new AbortController();
        read(ctrl.signal).then(update).catch(() => onDisconnect());
      };
      return socketService.subscribe(triggerRefresh);
    },
    monitor: {
      async selectDirectory() {
        const res = await fetch(`${API_BASE_URL}/browse-directory`, { method: "POST" });
        const data = await res.json();
        return data?.directory || data?.path || null;
      },
      async start(directory: string) {
        await fetch(`${API_BASE_URL}/monitoring/directory`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ directory }),
        });
        await fetch(`${API_BASE_URL}/monitoring/start`, { method: "POST" });
      },
      async stop() {
        await fetch(`${API_BASE_URL}/monitoring/stop`, { method: "POST" });
      },
    },
    async exportDetectionPdf() {
      const res = await fetch(`${API_BASE_URL}/reports/${latestReportId}/pdf`);
      if (!res.ok) throw new Error(`PDF export failed: HTTP ${res.status}`);
      return res.blob();
    },
    soar: {
      async listPendingApprovals() {
        const res = await fetch(`${API_BASE_URL}/responses/pending`);
        if (!res.ok) throw new Error(`Pending approvals failed: HTTP ${res.status}`);
        return res.json();
      },
      async approveAction(actionId: string, approver = "soc-analyst", comment = "") {
        const res = await fetch(`${API_BASE_URL}/responses/${actionId}/approve`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ approver, reason: comment, comment }),
        });
        if (!res.ok) throw new Error(`Approve failed: HTTP ${res.status}`);
        return res.json();
      },
      async rejectAction(actionId: string, approver = "soc-analyst", comment = "") {
        const res = await fetch(`${API_BASE_URL}/responses/${actionId}/reject`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ approver, reason: comment, comment }),
        });
        if (!res.ok) throw new Error(`Reject failed: HTTP ${res.status}`);
        return res.json();
      },
      async executeAction(actionId: string, dryRun = true) {
        const res = await fetch(`${API_BASE_URL}/responses/${actionId}/execute`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ dry_run: dryRun }),
        });
        if (!res.ok) throw new Error(`Execute failed: HTTP ${res.status}`);
        return res.json();
      },
      async verifyIncident(incidentId: string, containmentConfirmed = true) {
        const res = await fetch(`${API_BASE_URL}/incidents/${incidentId}/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ containment_confirmed: containmentConfirmed }),
        });
        if (!res.ok) throw new Error(`Verify failed: HTTP ${res.status}`);
        return res.json();
      },
      async exportIncidentPdf(incidentId: string) {
        const res = await fetch(`${API_BASE_URL}/incidents/${incidentId}/pdf`);
        if (!res.ok) throw new Error(`Incident PDF export failed: HTTP ${res.status}`);
        return res.blob();
      },
      async chatAboutIncident(incidentId: string, question: string) {
        const res = await fetch(`${API_BASE_URL}/incidents/${incidentId}/chat`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ question }),
        });
        if (!res.ok) throw new Error(`Incident chat failed: HTTP ${res.status}`);
        return res.json();
      },
    },
  };
}
