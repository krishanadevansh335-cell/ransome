import { useEffect, useState } from "react";
import { Stage5ApprovalPanel, type Stage5PendingAction } from "./Stage5ApprovalPanel";
import {
  Activity,
  ListFilter,
  Shield,
  Layers,
  Share2,
  ScanFace,
  FileText,
  Cpu,
  Network,
  Folder,
  Monitor,
  CheckCircle2,
  Download,
  ChevronDown,
  ArrowUpRight,
  Database,
  Workflow,
  Sparkles,
} from "lucide-react";
import type { Snapshot, Stage, SecurityAdapter } from "./contracts";
import { Panel, Badge } from "./Glass";
export function EventList({
  data,
  full = false,
  title = "Recent security events",
  go,
}: {
  data?: Snapshot;
  full?: boolean;
  title?: string;
  go?: (s: string) => void;
}) {
  const [q, Q] = useState(""),
    [source, S] = useState("All sources"),
    [severity, V] = useState("All severities"),
    [open, O] = useState("");
  const rows = data?.events
    ?.filter(
      (e) =>
        (source === "All sources" || e.source === source) &&
        (severity === "All severities" || severity === e.severity) &&
        (e.description + " " + e.id + " " + e.detail)
          .toLowerCase()
          .includes(q.toLowerCase()),
    )
    .slice(0, full ? 200 : 4);
  return (
    <Panel
      title={title}
      icon={ListFilter}
      action={
        !full && go ? (
          <button className="link" onClick={() => go("Log Intelligence")}>
            View all <ArrowUpRight size={13} />
          </button>
        ) : undefined
      }
      className="events"
    >
      {full && (
        <div className="filters">
          <input
            aria-label="Search events"
            placeholder="Search evidence…"
            value={q}
            onChange={(e) => Q(e.target.value)}
          />
          <select
            aria-label="Event source"
            value={source}
            onChange={(e) => S(e.target.value)}
          >
            {["All sources", "Filesystem", "Network", "Process", "System"].map(
              (x) => (
                <option key={x}>{x}</option>
              ),
            )}
          </select>
          <select
            aria-label="Severity"
            value={severity}
            onChange={(e) => V(e.target.value)}
          >
            {["All severities", "LOW", "GUARDED", "HIGH", "CRITICAL"].map(
              (x) => (
                <option key={x}>{x}</option>
              ),
            )}
          </select>
        </div>
      )}
      <div className="eventhead">
        <span>TIME · UTC</span>
        <span>SECURITY EVENT</span>
        <span>SEVERITY</span>
      </div>
      {rows?.map((e) => (
        <div key={e.id}>
          <button
            className="eventrow"
            aria-expanded={e.id === open}
            onClick={() => O(open === e.id ? "" : e.id)}
          >
            <time>{e.timestamp.slice(11, 19)}</time>
            <span>
              {e.description}
              <small>{e.source}</small>
            </span>
            <Badge tone={e.severity.toLowerCase()}>{e.severity}</Badge>
          </button>
          {open === e.id && (
            <div className="details">
              {e.id} · {e.detail}
              <br />
              Related incident · {e.incident ?? "None recorded"}
            </div>
          )}
        </div>
      ))}
      {!rows?.length && (
        <div className="empty">
          {data?.events ? "No matching events" : "No recorded events available"}
        </div>
      )}
    </Panel>
  );
}
export function AICore({
  go,
  data,
}: {
  go?: (s: string) => void;
  data?: Snapshot;
}) {
  return (
    <Panel
      title="ARGUS AI Core"
      icon={Sparkles}
      className="ai"
      action={<Badge>{data?.investigation?.state ?? "Offline"}</Badge>}
    >
      <div className="orbscene">
        <div className="orbit" />
        <div
          className={
            "orb " + (data?.investigation?.state.toLowerCase() ?? "offline")
          }
        />
      </div>
      <div className="aifoot">
        <b>{go ? "AI Investigator" : "Investigation subsystem"}</b>
        <small>
          {data?.investigation?.finding ??
            (data?.investigation
              ? data.investigation.state
              : "Awaiting investigator connection")}
        </small>
        {go && (
          <button
            aria-label="Open AI Investigator"
            onClick={() => go("AI Investigator")}
          >
            Open workspace <ArrowUpRight size={14} />
          </button>
        )}
      </div>
    </Panel>
  );
}
export function Rows({
  title,
  rows,
  icon = Layers,
}: {
  title: string;
  rows: [string, string][];
  icon?: typeof Layers;
}) {
  return (
    <Panel title={title} icon={icon}>
      <div className="rows">
        {rows.map(([k, v]) => (
          <div key={k}>
            <span>{k}</span>
            <b>{v}</b>
          </div>
        ))}
      </div>
    </Panel>
  );
}
export function Topology({ data }: { data?: Snapshot }) {
  const [selected, select] = useState<string | null>(null);
  return (
    <Panel title="Network nexus" icon={Share2}>
      <div className="topology">
        <svg
          viewBox="0 0 320 124"
          role="img"
          aria-label={
            data
              ? "Endpoint and recorded remote connections"
              : "No observed connections"
          }
        >
          {data?.connections?.map((c, i) => {
            const x = 40 + 80 * i;
            return (
              <g
                key={c.remote}
                role="button"
                tabIndex={0}
                aria-label={"Inspect " + c.remote}
                onClick={() => select(c.remote)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    select(c.remote);
                  }
                }}
              >
                <path
                  d={"M160 26 Q160 66 " + x + " 86"}
                  fill="none"
                  stroke="#58909f"
                />
                <circle
                  cx={x}
                  cy="86"
                  r={selected === c.remote ? 8 : 5}
                  fill="#86c7dd"
                />
                <text x={x} y="105">
                  {c.remote}
                </text>
              </g>
            );
          })}
          <circle cx="160" cy="26" r="12" fill="#2d414b" stroke="#83b6c2" />
        </svg>
      </div>
      <footer>
        <Network size={13} />
        {selected && data?.connections
          ? data.connections
              .filter((c) => c.remote === selected)
              .map((c) => c.remote + " · " + c.protocol + " · " + c.process)
              .join("")
          : data?.connections
            ? data.endpoint
            : "Network collector unavailable"}
      </footer>
    </Panel>
  );
}
export const stages: Stage[] = [
  "Open",
  "Investigating",
  "Awaiting approval",
  "In response",
  "Resolved",
];
export function Incidents({ data }: { data?: Snapshot }) {
  const [id, select] = useState("");
  return (
    <Panel title="Incident records" icon={Shield}>
      {data?.incidents?.map((x) => (
        <div key={x.id}>
          <button
            className="record"
            onClick={() => select(x.id === id ? "" : x.id)}
          >
            <span>
              <small>{x.id}</small>
              {x.name}
            </span>
            <Badge tone={x.severity.toLowerCase()}>{x.stage}</Badge>
            <ChevronDown size={14} />
          </button>
          {id === x.id && (
            <div className="details">
              {x.endpoint} · {x.severity}
              <br />
              {x.note}
            </div>
          )}
        </div>
      ))}
      {!data?.incidents && (
        <div className="empty">Incident service unavailable</div>
      )}
    </Panel>
  );
}
export function download(data: Snapshot) {
  const a = document.createElement("a"),
    url = URL.createObjectURL(
      new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
    );
  a.href = url;
  a.download = "argus-snapshot.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export function Modules({
  name,
  data,
  adapter,
}: {
  name: string;
  data?: Snapshot;
  adapter?: SecurityAdapter;
}) {
  const absent = "Unavailable";
  const unavailable = (title: string, labels: string[], icon = Database) => (
    <Rows title={title} icon={icon} rows={labels.map((k) => [k, absent])} />
  );
  const [run, R] = useState(0);
  const [incidentId, setIncidentId] = useState("");
  const [pendingActions, setPendingActions] = useState<Stage5PendingAction[]>([]);

  const refreshApprovals = async () => {
    try {
      const res = await window.argusAdapter?.soar?.listPendingApprovals();
      if (res?.pending_actions) setPendingActions(res.pending_actions);
    } catch {
      // Backend offline or unavailable
    }
  };

  useEffect(() => {
    refreshApprovals();
  }, [data?.asOf]);
  const routines = [
    "Triage file activity",
    "Review endpoint evidence",
    "Document incident findings",
  ];
  switch (name) {
    case "Network Security":
      return (
        <>
          <Topology data={data} />
          <Rows
            title="Active connections"
            icon={Network}
            rows={
              data?.connections?.map((c) => [
                c.remote,
                c.protocol + " · " + c.process,
              ]) ?? [["Connection collector", absent]]
            }
          />
          {unavailable("Traffic evidence", [
            "Inbound / outbound bytes",
            "DNS evidence",
            "Flagged connections",
            "Incident correlation",
          ])}
        </>
      );
    case "Incident Management":
      return (
        <>
          <Incidents data={data} />
          <Rows
            title="Incident lifecycle"
            rows={stages.map((s) => [
              s,
              data?.incidents
                ? String(data.incidents.filter((x) => x.stage === s).length)
                : "—",
            ])}
          />
        </>
      );
    case "Response Runbooks":
      return (
        <Panel
          title="Runbook library"
          icon={Workflow}
          action={<Badge>Recommendation only</Badge>}
        >
          <div className="filters">
            <select
              aria-label="Select runbook"
              value={run}
              onChange={(e) => R(+e.target.value)}
            >
              {routines.map((x, i) => (
                <option key={x} value={i}>
                  {x}
                </option>
              ))}
            </select>
          </div>
          <ol className="steps">
            {[
              [
                "Review the file event sequence",
                "Inspect related endpoint evidence",
                "Request analyst review",
              ],
              [
                "Identify affected endpoint",
                "Review system and honeypot evidence",
                "Record findings",
              ],
              [
                "Select the incident",
                "Reference observed evidence",
                "Review the incident summary",
              ],
            ][run].map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ol>
          <footer>
            <CheckCircle2 size={14} />
            Live Stage 5 SOAR Approval & Execution
          </footer>
          <Stage5ApprovalPanel
            actions={pendingActions}
            onApprove={async (id) => {
              await window.argusAdapter?.soar?.approveAction(id);
              await refreshApprovals();
            }}
            onReject={async (id) => {
              await window.argusAdapter?.soar?.rejectAction(id);
              await refreshApprovals();
            }}
            onExecute={async (id, dryRun) => {
              await window.argusAdapter?.soar?.executeAction(id, dryRun);
              await refreshApprovals();
            }}
            onVerify={async (incId) => {
              await window.argusAdapter?.soar?.verifyIncident(incId, true);
              await refreshApprovals();
            }}
          />
        </Panel>
      );
    case "AI Investigator": {
      const incident = data?.incidents?.find((item) => item.id === incidentId);
      const observations = data?.events?.filter(
        (event) => event.incident === incidentId,
      );
      return (
        <>
          <AICore data={data} />
          <Panel
            title="Investigation workspace"
            icon={ScanFace}
            className="investigation-workspace"
          >
            <div className="filters">
              <label>
                Incident
                <select
                  aria-label="Incident selection"
                  value={incident?.id ?? ""}
                  onChange={(event) => setIncidentId(event.target.value)}
                >
                  <option value="">Select an incident</option>
                  {data?.incidents?.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.id} · {item.name}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            {incident ? (
              <div className="case-summary">
                <Badge tone={incident.severity.toLowerCase()}>
                  {incident.severity}
                </Badge>
                <h3>{incident.name}</h3>
                <p>
                  {incident.endpoint} · {incident.stage}
                </p>
                {incident.note && <p>{incident.note}</p>}
              </div>
            ) : (
              <p className="empty">
                {data?.incidents?.length
                  ? "Choose a case to inspect its endpoint and linked observations."
                  : "No incidents available for review."}
              </p>
            )}
          </Panel>
          {incident && (
            <EventList
              full
              title="Linked observations"
              data={
                data && observations
                  ? { ...data, events: observations }
                  : undefined
              }
            />
          )}
          <Panel title="AI findings" icon={Sparkles}>
            <div className="empty">
              {data?.investigation?.finding ??
                "No AI findings recorded for this workspace."}
            </div>
          </Panel>
        </>
      );
    }
    case "ML Model Intelligence":
      return (
        <>
          <Rows
            title="Documented model configuration"
            icon={Cpu}
            rows={[
              ["Classifier", "Random Forest"],
              ["Feature schema", "33 features"],
              ["Locked threshold", "0.69"],
              ["Observation window", "30 seconds"],
              ["Deployed version", absent],
            ]}
          />
          {unavailable("Internal evaluation", [
            "Verified metrics",
            "Confusion matrix",
            "ROC / PR curves",
            "Feature importance",
          ])}
          {unavailable("MLRan evaluation", [
            "Verified metrics",
            "Evaluation artifacts",
            "Model limitations",
          ])}
        </>
      );
    case "System Health":
      return (
        <>
          {unavailable("Infrastructure health", [
            "CPU utilization",
            "RAM utilization",
            "Disk activity",
            "Network utilization",
            "Uptime",
          ])}
          {unavailable("Sensor health", [
            "Database",
            "Socket.IO",
            "Watchdog",
            "ML model",
            "Network collector",
            "AI subsystem",
          ])}
          <Rows
            title="Console connection"
            rows={[
              [
                "Snapshot adapter",
                window.argusAdapter ? "Configured" : "Not configured",
              ],
              ["Last snapshot", data?.asOf ?? absent],
            ]}
          />
        </>
      );
    case "Threat Intelligence":
      return (
        <>
          {unavailable("Intelligence sources", [
            "Indicator feeds",
            "Reputation provider",
            "Technique mappings",
          ])}
          {unavailable("Indicator matches", [
            "File hashes",
            "Network indicators",
            "Correlated evidence",
          ])}
        </>
      );
    case "Reports & Analytics":
      return (
        <>
          <Panel title="Security activity report" icon={FileText}>
            <div className="empty">
              {data
                ? "Export the selected security snapshot and its referenced evidence."
                : "Reporting service unavailable"}
            </div>
            <div className="filters">
              <PdfExport adapter={adapter} />
              <button disabled={!data} onClick={() => data && download(data)}>
                <Download size={14} /> Export snapshot JSON
              </button>
            </div>
          </Panel>
          {unavailable("Report services", [
            ...(adapter?.exportDetectionPdf ? [] : ["Detection PDF"]),
            "Investigation reports",
            "Response history",
          ])}
        </>
      );
    case "Live Monitoring":
      return (
        <>
          <MonitorControls data={data} adapter={adapter} />
          <Rows
            title="Filesystem activity"
            icon={Activity}
            rows={Object.entries(
              data?.files ?? {
                Created: "—",
                Modified: "—",
                Renamed: "—",
                Deleted: "—",
              },
            ).map(([k, v]) => [k, String(v)])}
          />
          <EventList full data={data} />
        </>
      );
    case "Endpoint Security":
    case "Threat Detection":
      return (
        <>
          <Rows
            title="Detection evidence"
            icon={Shield}
            rows={[
              ["Endpoint", data?.endpoint ?? absent],
              ["Risk score", String(data?.risk?.score ?? "—")],
              ["Classification", data?.risk?.classification ?? absent],
              ["Honeypot", data?.risk?.honeypot ?? absent],
              ["System / VSS", data?.risk?.system ?? absent],
            ]}
          />
          {unavailable("Behavioural analysis", [
            "Entropy",
            "Extension changes",
            "Risk contributions",
            "Process telemetry",
          ])}
          <EventList full data={data} title="Detection history" />
        </>
      );
    default:
      return (
        <EventList
          full
          data={data}
          title={
            name === "Investigation Timeline"
              ? "Chronological evidence"
              : "Unified security logs"
          }
        />
      );
  }
}

function MonitorControls({
  data,
  adapter,
}: {
  data?: Snapshot;
  adapter?: SecurityAdapter;
}) {
  const [directory, setDirectory] = useState(data?.monitoring?.directory ?? ""),
    [busy, setBusy] = useState(false),
    [feedback, setFeedback] = useState("");
  const ctl = adapter?.monitor;
  async function act(action: "select" | "start" | "stop") {
    if (!ctl || busy) return;
    setBusy(true);
    setFeedback("");
    try {
      if (action === "select") {
        const selected = await ctl.selectDirectory();
        if (selected) setDirectory(selected);
      } else {
        if (action === "start") await ctl.start(directory);
        else await ctl.stop();
        setFeedback("Controller acknowledged the request.");
      }
    } catch {
      setFeedback("Controller request failed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <Panel title="Filesystem monitor" icon={Folder}>
      <div className="filters">
        <input
          aria-label="Monitored directory"
          value={directory}
          readOnly
          placeholder={
            ctl ? "Select a directory" : "Directory service unavailable"
          }
        />
        <button disabled={busy || !ctl} onClick={() => act("select")}>
          Choose directory
        </button>
        <button
          disabled={
            busy || !ctl || !directory || data?.monitoring?.running !== false
          }
          onClick={() => act("start")}
        >
          Start monitoring
        </button>
        <button
          disabled={busy || !ctl || !data?.monitoring?.running}
          onClick={() => act("stop")}
        >
          Stop
        </button>
      </div>
      {feedback && (
        <p className="details" role="status">
          {feedback}
        </p>
      )}
      {data?.monitoring && (
        <div className="details">
          Duration · {data.monitoring.durationSeconds}s <br />
          Observation window{" "}
          <progress value={data.monitoring.windowProgress} max={1} />
        </div>
      )}
      <footer>
        <Monitor size={14} />
        {data?.monitoring?.sensorStatus ?? "Watchdog controller disconnected"}
      </footer>
    </Panel>
  );
}

export function FileActivity({ data }: { data?: Snapshot }) {
  const entries = Object.entries(
    data?.files ?? { Created: 0, Modified: 0, Renamed: 0, Deleted: 0 },
  );
  const max = Math.max(1, ...entries.map((x) => x[1]));
  return (
    <Panel title="Filesystem activity" icon={Folder}>
      <div className="filebars">
        {entries.map(([key, value]) => (
          <div key={key}>
            <label>{key}</label>
            <div>
              <i style={{ width: (value / max) * 100 + "%" }} />
            </div>
            <b>{data?.files ? value.toLocaleString() : "—"}</b>
          </div>
        ))}
      </div>
      <footer>
        <Activity size={13} />
        {data
          ? "Recorded filesystem event counts"
          : "Filesystem collector unavailable"}
      </footer>
    </Panel>
  );
}

function PdfExport({ adapter }: { adapter?: SecurityAdapter }) {
  const [busy, B] = useState(false),
    [error, E] = useState("");
  async function save() {
    if (!adapter?.exportDetectionPdf || busy) return;
    B(true);
    E("");
    try {
      const pdf = await adapter.exportDetectionPdf();
      const url = URL.createObjectURL(pdf);
      const a = document.createElement("a");
      a.href = url;
      a.download = "argus-detection-report.pdf";
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      E("PDF request failed.");
    } finally {
      B(false);
    }
  }
  return (
    <>
      <button onClick={save} disabled={!adapter?.exportDetectionPdf || busy}>
        <Download size={14} />
        {busy ? "Preparing PDF…" : "Detection PDF"}
      </button>
      {error && <span role="alert">{error}</span>}
    </>
  );
}
