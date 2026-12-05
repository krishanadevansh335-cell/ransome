import { useEffect, useRef, useState } from "react";
import { MessageCircle, Ticket as Icon, X } from "lucide-react";
import { Panel } from "./Glass";
import { AutomatedResponsePanel } from "./AutomatedResponsePanel";
export const ticketPages = ["Threat Ticket", "Response", "All Tickets"];
type Ticket = {
  rawId: number;
  id: string;
  title: string;
  source: string;
  description: string;
  received: string;
  category: string;
  severity: string;
  status: string;
  note: string;
  host?: string;
  monitoredPath?: string;
  riskScore?: number | null;
  mlProbability?: number | null;
  evidence?: Record<string, any> | null;
  recommendedActions?: string[];
};

function safeJsonParse<T>(raw: any, fallback: T): T {
  if (!raw) return fallback;
  if (typeof raw !== "string") return raw as T;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}
const columns: (keyof Ticket)[] = [
  "id",
  "title",
  "source",
  "received",
  "category",
  "severity",
  "status",
  "description",
  "note",
];
function exportRegister(tickets: Ticket[]) {
  const escape = (raw: string) => {
    const safe = /^\s*[=+@-]|^[\t\r\n]/.test(raw) ? "'" + raw : raw;
    return '"' + safe.replaceAll('"', '""') + '"';
  };
  const csv = [columns, ...tickets.map((t) => columns.map((k) => String(t[k] ?? "")))]
    .map((row) => row.map(escape).join(","))
    .join("\r\n");
  const url = URL.createObjectURL(
    new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = "argus-ticket-register.csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
const report = (t: Ticket) =>
  [
    t.id + " · " + t.title,
    "Source: " + t.source,
    "Received: " + t.received,
    "Description: " + (t.description || "None supplied"),
    "Classification: " + t.category + " · " + t.severity,
    "Response: " + t.status,
    "Analyst note: " + (t.note || "None recorded"),
  ].join("\n");
export function Tickets({
  page,
  demo,
  go,
}: {
  page: string;
  demo: boolean;
  go: (p: string) => void;
}) {
  const [items, set] = useState<Ticket[]>([]);
  const [selected, select] = useState(""),
    [alerts, notify] = useState<string[]>([]),
    [connected, connect] = useState(false),
    [ticketEvents, setTicketEvents] = useState<any[]>([]),
    [chat, open] = useState(false),
    [question, ask] = useState(""),
    [messages, log] = useState<string[]>([]),
    [feedback, status] = useState("");
  const seen = useRef<Set<string> | null>(null);
  useEffect(() => {
    const sbUrl = (import.meta.env.VITE_SUPABASE_URL || "").replace(/\/$/, "");
    const sbKey = import.meta.env.VITE_SUPABASE_ANON_KEY || "";
    if (!sbUrl || !sbKey) {
      connect(false);
      return;
    }

    let cancelled = false;
    const poll = async () => {
      try {
        const res = await fetch(
          `${sbUrl}/rest/v1/tickets?select=*&order=id.desc&limit=50`,
          {
            headers: {
              apikey: sbKey,
            },
          }
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        if (cancelled || !Array.isArray(data)) return;
        const rows: Ticket[] = data.map((row: any) => ({
          rawId: Number(row.id),
          id: String(row.ticket_number || `TKT-${row.id}`),
          title: String(row.title || "Untitled Ticket"),
          source: String(row.source || row.host || "supabase"),
          description: String(row.description || ""),
          received: String(row.created_at || row.first_seen || ""),
          category: String(row.classification || "RANSOMWARE"),
          severity: String(row.severity || "HIGH"),
          status: String(row.status || "OPEN"),
          note: String(row.resolution_notes || ""),
          host: row.host ? String(row.host) : undefined,
          monitoredPath: row.monitored_path ? String(row.monitored_path) : undefined,
          riskScore: row.risk_score != null ? Number(row.risk_score) : null,
          mlProbability: row.ml_probability != null ? Number(row.ml_probability) : null,
          evidence: safeJsonParse<Record<string, any> | null>(row.evidence_json || row.evidence, null),
          recommendedActions: safeJsonParse<string[]>(row.recommended_actions_json || row.recommended_actions, []),
        }));
        const news = rows.filter((t) => !seen.current?.has(t.id));
        if (news.length) notify((old) => [...old, ...news.map((t) => t.id)]);
        seen.current = new Set(rows.map((t) => t.id));
        set(rows);
        connect(true);
      } catch {
        if (!cancelled) connect(false);
      }
    };

    poll();
    const timer = setInterval(poll, 3000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);
  const t = items.find((x) => x.id === selected) ?? items[0];
  function choose(id: string) {
    select(id);
    status("");
    log([]);
  }
  useEffect(() => {
    if (!t?.rawId) {
      setTicketEvents([]);
      return;
    }
    const sbUrl = (import.meta.env.VITE_SUPABASE_URL || "").replace(/\/$/, "");
    const sbKey = import.meta.env.VITE_SUPABASE_ANON_KEY || "";
    if (!sbUrl || !sbKey) return;
    fetch(
      `${sbUrl}/rest/v1/ticket_events?ticket_id=eq.${t.rawId}&select=*&order=id.desc&limit=50`,
      { headers: { apikey: sbKey } }
    )
      .then((r) => (r.ok ? r.json() : []))
      .then((rows) => {
        if (Array.isArray(rows)) setTicketEvents(rows);
      })
      .catch(() => {});
  }, [t?.rawId, t?.status]);

  async function runTransition(nextStatus: string, noteOverride?: string) {
    if (!t) return;
    const noteVal = (noteOverride !== undefined ? noteOverride : t.note || "").trim();
    if ((nextStatus === "RESOLVED" || nextStatus === "FALSE_POSITIVE") && !noteVal) {
      status(`Mandatory ${nextStatus === "FALSE_POSITIVE" ? "justification" : "resolution notes"} required.`);
      return;
    }
    try {
      const apiBase = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:5000/api").replace(/\/$/, "");
      const res = await fetch(`${apiBase}/tickets/${t.rawId}/transition`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          status: nextStatus,
          resolution_notes: noteVal,
          actor: "it_desk",
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        status(err.error || "Transition failed.");
        return;
      }
      set(items.map((x) => (x.id === t.id ? { ...x, status: nextStatus, note: noteVal || x.note } : x)));
      status(`Updated to ${nextStatus}`);
    } catch {
      status("Could not save. Please retry.");
    }
  }

  async function save(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!t) return;
    const fields = Object.fromEntries(new FormData(e.currentTarget));
    try {
      if (!demo) {
        const apiBase = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:5000/api").replace(/\/$/, "");
        const res = await fetch(`${apiBase}/tickets/${t.rawId}/transition`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            status: fields.status ? String(fields.status) : undefined,
            resolution_notes: fields.note !== undefined ? String(fields.note) : "",
            actor: "it_desk",
          }),
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          status(err.error || "Could not save. Please retry.");
          return;
        }
      }
      set((old) => old.map((x) => (x.id === t.id ? { ...x, ...fields } : x)));
      status("Saved");
    } catch {
      status("Could not save. Please retry.");
    }
  }
  async function answer(q: string) {
    if (!q.trim()) return;
    if (!t) {
      log((old) => [...old, "You · " + q, "Assistant · No ticket is selected."]);
      ask("");
      return;
    }
    log((old) => [...old, "You · " + q]);
    ask("");
    try {
      const chatFn = (window as any).argusAdapter?.soar?.chatAboutIncident;
      if (!chatFn) {
        log((old) => [...old, "Assistant · Chat adapter unavailable."]);
        return;
      }
      const res = await chatFn(t.id, q);
      const tag = res?.assistant_available === false ? " [fallback]" : "";
      log((old) => [...old, `Assistant${tag} · ${res?.answer || "No response"}`]);
    } catch (err: any) {
      log((old) => [...old, `Assistant · Backend chat unavailable (${err?.message || "error"}).`]);
    }
  }
  const field = (
    name: string,
    label: string,
    value: string,
    options: string[],
  ) => (
    <label>
      {label}
      <select name={name} defaultValue={value}>
        {options.map((x) => (
          <option key={x}>{x}</option>
        ))}
      </select>
    </label>
  );
  return (
    <>
      {alerts.length > 0 && (
        <div className="ticket-alert" role="status">
          <Icon size={17} />
          <span>
            Incoming ticket · {alerts[0]}{" "}
            {alerts.length > 1 && `(+${alerts.length - 1})`}
          </span>
          <button
            onClick={() => {
              choose(alerts[0]);
              notify(alerts.slice(1));
              go("Threat Ticket");
            }}
          >
            Review
          </button>
          <button
            aria-label="Dismiss ticket prompt"
            onClick={() => notify(alerts.slice(1))}
          >
            <X size={14} />
          </button>
        </div>
      )}
      {page === "All Tickets" && (
        <Panel
          title="Issued tickets"
          icon={Icon}
          action={
            <span className="micro">
              {demo ? "Demo · " : ""}
              {items.length} tickets
            </span>
          }
        >
          <div className="ticket-form">
            <button
              disabled={!items.length}
              onClick={() => exportRegister(items)}
            >
              Download all tickets (CSV)
            </button>
            {items.length ? (
              <div className="register-scroll">
                <table className="register">
                  <thead>
                    <tr>
                      {[
                        "Ticket",
                        "Source",
                        "Received (UTC)",
                        "Severity",
                        "Status",
                      ].map((h) => (
                        <th key={h}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((row) => (
                      <tr key={row.id}>
                        <td>
                          <button
                            onClick={() => {
                              choose(row.id);
                              go("Threat Ticket");
                            }}
                          >
                            {row.id} · {row.title}
                          </button>
                        </td>
                        <td>{row.source}</td>
                        <td>{row.received.slice(0, 16).replace("T", " ")}</td>
                        <td>{row.severity}</td>
                        <td>{row.status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p>
                {connected
                  ? "No tickets have been issued."
                  : "Waiting for ticket intake."}
              </p>
            )}
          </div>
        </Panel>
      )}
      {(page === "Threat Ticket" || page === "Response") && (
        <Panel
          title="Ticket workspace"
          icon={Icon}
          action={
            <span className="micro">
              {demo
                ? "Sample queue"
                : connected
                  ? "Intake connected"
                  : "Connecting to intake"}
            </span>
          }
        >
            <div className="ticket-form">
            {t ? (
              <>
                <label>
                  Selected ticket
                  <select value={t.id} onChange={(e) => choose(e.target.value)}>
                    {items.map((x) => (
                      <option key={x.id} value={x.id}>
                        {x.id} · {x.title}
                      </option>
                    ))}
                  </select>
                </label>
                {page === "Threat Ticket" && (
                  <div className="ticket-record">
                    <small>{t.id}</small>
                    <h2>{t.title}</h2>
                    <dl>
                      {[
                        ["Source", t.source],
                        [
                          "Received",
                          new Date(t.received).toLocaleString("en-GB", {
                            timeZone: "UTC",
                          }) + " UTC",
                        ],
                        ["Status", t.status],
                        ["Classification", t.category + " · " + t.severity],
                      ].map(([k, v]) => (
                        <div key={k}>
                          <dt>{k}</dt>
                          <dd>{v}</dd>
                        </div>
                      ))}
                    </dl>
                    <h3>Reported activity</h3>
                  </div>
                )}
                <p>{t.description || "No description supplied."}</p>
                {page === "Threat Ticket" && (t.evidence || (t.recommendedActions && t.recommendedActions.length > 0)) && (
                  <div className="ticket-note">
                    <b>Synthetic Investigation Evidence</b>
                    {t.host && <p>Host: {t.host} · Path: {t.monitoredPath || "N/A"}</p>}
                    {t.riskScore != null && (
                      <p>
                        Risk Score: {t.riskScore}/100 · ML Probability:{" "}
                        {t.mlProbability != null ? `${(t.mlProbability * 100).toFixed(1)}%` : "N/A"}
                      </p>
                    )}
                    {t.evidence && (
                      <p>
                        Scenario: {String(t.evidence.scenario || "N/A")} · Files:{" "}
                        {Array.isArray(t.evidence.file_paths) ? t.evidence.file_paths.join(", ") : "N/A"}
                      </p>
                    )}
                    {t.recommendedActions && t.recommendedActions.length > 0 && (
                      <ul>
                        {t.recommendedActions.map((act, idx) => (
                          <li key={idx}>{act}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
                {page === "Threat Ticket" && t.note && (
                  <div className="ticket-note">
                    <b>Analyst note</b>
                    <p>{t.note}</p>
                  </div>
                )}
                <form key={page + t.id} onSubmit={save}>
                  {page === "Threat Ticket" ? (
                    <>
                      {field("category", "Threat category", t.category, [
                        "Unclassified",
                        "Endpoint",
                        "Network",
                        "Identity",
                        "Other",
                      ])}
                      {field("severity", "Analyst severity", t.severity, [
                        "Unassessed",
                        "LOW",
                        "GUARDED",
                        "HIGH",
                        "CRITICAL",
                      ])}
                    </>
                  ) : (
                    <>
                      {field("status", "Response status", t.status, [
                        "NEW",
                        "SENT_TO_IT_DESK",
                        "IN_PROGRESS",
                        "ESCALATED",
                        "RESOLVED",
                        "CLOSED",
                        "FALSE_POSITIVE",
                      ])}
                      <label>
                        Analyst note
                        <textarea
                          maxLength={4000}
                          name="note"
                          defaultValue={t.note}
                        />
                      </label>
                    </>
                  )}
                  <button>
                    Save {page === "Response" ? "response" : "classification"}
                  </button>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 10 }}>
                    <button type="button" onClick={() => runTransition("IN_PROGRESS")}>
                      Start Investigation
                    </button>
                    <button type="button" onClick={() => runTransition("ESCALATED")}>
                      Escalate
                    </button>
                    <button type="button" onClick={() => runTransition("RESOLVED")}>
                      Resolve
                    </button>
                    <button type="button" onClick={() => runTransition("CLOSED")}>
                      Close
                    </button>
                    <button type="button" onClick={() => runTransition("FALSE_POSITIVE")}>
                      Mark False Positive
                    </button>
                  </div>
                  <span role="status">{feedback}</span>
                </form>
              </>
            ) : (
              <p>
                {connected
                  ? "Waiting for the first external ticket."
                  : "Waiting for the intake service."}
              </p>
            )}
          </div>
        </Panel>
      )}
      <button
        className="chat-launch"
        onClick={() => open(!chat)}
        aria-expanded={chat}
      >
        <video
          src="/bloub-default-cycle.mp4"
          autoPlay
          loop
          muted
          playsInline
          style={{ width: 22, height: 22, borderRadius: "50%", objectFit: "cover" }}
        />{" "}
        Ticket assistant
      </button>
      {chat && (
        <section
          className="ticket-chat ticket-form"
          aria-label="Ticket chatbot"
        >
          <header>
            <b>Ticket assistant</b>
            <button aria-label="Close chatbot" onClick={() => open(false)}>
              <X size={16} />
            </button>
          </header>
          <small>
            Local guided assistant · {t?.id ?? "No ticket selected"}
          </small>
          <div className="chat-history" role="log">
            {messages.map((m, i) => (
              <p key={i}>{m}</p>
            ))}
          </div>
          <div>
            <button onClick={() => answer("Summarize ticket")}>Summary</button>{" "}
            <button onClick={() => answer("Next step")}>Next step</button>
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              answer(question);
            }}
          >
            <input
              aria-label="Message"
              placeholder="Ask about this ticket…"
              value={question}
              onChange={(e) => ask(e.target.value)}
            />
            <button>Send</button>
          </form>
        </section>
      )}
      {page === "Response" && t && (
        <AutomatedResponsePanel
          ticketId={t.id}
          title={t.title}
          category={t.category}
          scenario={t.evidence?.scenario ? String(t.evidence.scenario) : undefined}
        />
      )}
      {(page === "Threat Ticket" || page === "Response") && t && (
        <Panel title="Incident activity timeline" icon={Icon}>
          {ticketEvents.length === 0 ? (
            <p className="empty">No activity events recorded for {t.id}.</p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {ticketEvents.map((ev: any) => (
                <div
                  key={ev.id}
                  style={{
                    padding: "8px 10px",
                    borderRadius: 6,
                    border: "1px solid rgba(148, 163, 184, 0.18)",
                    fontSize: 12,
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <strong>{ev.event_type}</strong>
                    <span style={{ opacity: 0.7 }}>
                      {ev.actor || "system"} · {ev.timestamp ? new Date(ev.timestamp).toLocaleString("en-GB", { timeZone: "UTC" }) + " UTC" : ""}
                    </span>
                  </div>
                  {ev.detail_json && <div style={{ opacity: 0.85, marginTop: 2 }}>{ev.detail_json}</div>}
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}
    </>
  );
}
