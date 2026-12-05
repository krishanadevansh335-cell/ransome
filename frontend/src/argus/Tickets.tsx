import { useEffect, useRef, useState } from "react";
import { MessageCircle, Ticket as Icon, X } from "lucide-react";
import { Panel } from "./Glass";
export const ticketPages = ["Threat Ticket", "Response", "All Tickets"];
type Ticket = {
  id: string;
  title: string;
  source: string;
  description: string;
  received: string;
  category: string;
  severity: string;
  status: string;
  note: string;
};
const sample: Ticket = {
  id: "DEMO-101",
  title: "Unexpected sign-in on the finance shared account",
  source: "Service desk · Sample queue",
  description:
    "At 14:24 UTC, Finance reported a sign-in notification for its shared mailbox during a period when the team was away. The service desk attached the notification timestamp and requested a review of account activity. The cause is still under investigation.",
  received: "2026-12-04T14:32:00Z",
  category: "Unclassified",
  severity: "Unassessed",
  status: "Awaiting review",
  note: "Confirm the sign-in with the mailbox owner and compare it with the identity provider’s audit log.",
};
const scenarios: Ticket[] = [
  sample,
  ...[
    [
      "Engineering",
      "Build runner stopped reporting",
      "The nightly build completed, but its endpoint sensor missed two check-ins.",
      "Endpoint",
      "GUARDED",
      "Investigating",
      "Confirm sensor status with the runner owner.",
    ],
    [
      "Facilities",
      "Badge printer on the guest network",
      "A replacement badge printer appeared on the visitor network after installation.",
      "Network",
      "LOW",
      "Resolved",
      "Facilities confirmed the printer was moved to its assigned network.",
    ],
    [
      "People Operations",
      "Unexpected access to onboarding folder",
      "A quarterly access review found an expired contractor group on the onboarding folder.",
      "Identity",
      "HIGH",
      "Contained",
      "The group was removed pending review of the access history.",
    ],
    [
      "Design Studio",
      "Unrecognized extension on a shared workstation",
      "A designer reported a browser extension that was absent from the studio software list.",
      "Endpoint",
      "GUARDED",
      "Awaiting review",
      "Check the managed extension inventory.",
    ],
    [
      "Research Lab",
      "Backup verification missed its scheduled window",
      "The backup completed, but the verification job did not produce its expected receipt.",
      "Other",
      "LOW",
      "Investigating",
      "Compare the job log with the maintenance calendar.",
    ],
  ].map(
    ([source, title, description, category, severity, status, note], i) => ({
      id: "DEMO-" + (102 + i),
      received: new Date(
        Date.parse(sample.received) - (i + 1) * 3600000,
      ).toISOString(),
      source,
      title,
      description,
      category,
      severity,
      status,
      note,
    }),
  ),
];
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
  const csv = [columns, ...tickets.map((t) => columns.map((k) => t[k]))]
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
  const [items, set] = useState<Ticket[]>(() => {
    if (!demo) return [];
    const saved: Ticket[] = JSON.parse(
      sessionStorage.getItem("argus.demoTickets") || JSON.stringify([sample]),
    ).map((x: Ticket) =>
      x.id === sample.id && x.title === "Review unusual endpoint activity"
        ? {
            ...x,
            title: sample.title,
            source: sample.source,
            description: sample.description,
            note: x.note || sample.note,
          }
        : x,
    );
    return [
      ...saved,
      ...scenarios.filter((seed) => !saved.some((t) => t.id === seed.id)),
    ];
  });
  const [selected, select] = useState(""),
    [alerts, notify] = useState<string[]>([]),
    [connected, connect] = useState(false),
    [chat, open] = useState(false),
    [question, ask] = useState(""),
    [messages, log] = useState<string[]>([]),
    [feedback, status] = useState("");
  const seen = useRef<Set<string> | null>(null);
  useEffect(() => {
    if (demo) {
      sessionStorage.setItem("argus.demoTickets", JSON.stringify(items));
    }
  }, [items, demo]);
  useEffect(() => {
    if (demo) return;
    const stream = new EventSource("/api/tickets/stream");
    stream.onmessage = (e) => {
      const rows: Ticket[] = JSON.parse(e.data);
      const news = rows.filter((t) => !seen.current?.has(t.id));
      if (news.length) notify((old) => [...old, ...news.map((t) => t.id)]);
      seen.current = new Set(rows.map((t) => t.id));
      set(rows);
      connect(true);
    };
    stream.onerror = () => connect(false);
    return () => stream.close();
  }, [demo]);
  const t = items.find((x) => x.id === selected) ?? items[0];
  function choose(id: string) {
    select(id);
    status("");
    log([]);
  }
  async function save(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!t) return;
    const fields = Object.fromEntries(new FormData(e.currentTarget));
    try {
      if (!demo) {
        const res = await fetch("/api/tickets/review", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Argus-Review": "1",
          },
          body: JSON.stringify({ id: t.id, ...fields }),
        });
        if (!res.ok) throw Error();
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
            {demo && (
              <button
                onClick={() => {
                  const id = "DEMO-" + crypto.randomUUID().slice(0, 8);
                  set([
                    {
                      ...scenarios[1 + (items.length % (scenarios.length - 1))],
                      id,
                      received: new Date().toISOString(),
                      status: "Awaiting review",
                      category: "Unclassified",
                      severity: "Unassessed",
                      note: "",
                    },
                    ...items,
                  ]);
                  notify([...alerts, id]);
                }}
              >
                Simulate incoming ticket
              </button>
            )}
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
                        "Awaiting review",
                        "Investigating",
                        "Contained",
                        "Resolved",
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
    </>
  );
}
