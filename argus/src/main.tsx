import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  Radio,
  Radar,
  Monitor,
  Network,
  ScrollText,
  ScanFace,
  Globe,
  ShieldAlert,
  Workflow,
  History,
  ChartNoAxesCombined,
  Cpu,
  HeartPulse,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Bell,
  Sun,
  Moon,
  Maximize,
  Minimize,
  ChevronDown,
  ChevronRight,
  Clock3,
  Activity,
  Layers,
  TriangleAlert,
  MonitorCheck,
  Crosshair,
  Menu,
  X,
  Check,
  SlidersHorizontal,
  Database,
  Pause,
  Play,
  FlaskConical,
  UserRound,
  Server,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { Mark, Panel, Badge } from "./Glass";
import { Terrain } from "./Terrain";
import { LiquidGlass } from "./LiquidGlass";
import { Pulse, ThreatCore } from "./Charts";
import {
  Modules,
  FileActivity,
  EventList,
  AICore,
  Rows,
  Topology,
  stages,
} from "./modules";
import type { Snapshot } from "./contracts";
import { demo } from "./demo";
import "@fontsource/inter/400.css";
import "@fontsource/inter/500.css";
import "@fontsource/inter/600.css";
import "@fontsource/inter/700.css";
import "@fontsource/jetbrains-mono/400.css";
import "./style.css";
const groups: { name: string; items: [string, LucideIcon][] }[] = [
  {
    name: "Command center",
    items: [
      ["Overview", LayoutDashboard],
      ["Live Monitoring", Radio],
      ["Threat Detection", Radar],
      ["AI Investigator", ScanFace],
    ],
  },
  {
    name: "Security intelligence",
    items: [
      ["Endpoint Security", Monitor],
      ["Network Security", Network],
      ["Log Intelligence", ScrollText],
      ["Threat Intelligence", Globe],
    ],
  },
  {
    name: "Incident response",
    items: [
      ["Incident Management", ShieldAlert],
      ["Response Runbooks", Workflow],
      ["Investigation Timeline", History],
      ["Reports & Analytics", ChartNoAxesCombined],
    ],
  },
  {
    name: "System",
    items: [
      ["ML Model Intelligence", Cpu],
      ["System Health", HeartPulse],
      ["Settings", Settings],
    ],
  },
];
const all = groups.flatMap((g) => g.items);
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-");
const current = () =>
  all.find(([s]) => slug(s) === location.hash.slice(1))?.[0] ?? "Overview";
function stored(k: string, f: string) {
  return localStorage.getItem("argus." + k) ?? f;
}
function Spark({ i }: { i: number }) {
  const ys = [
    [24, 23, 25, 20, 21, 15, 18, 10, 14, 12, 17, 8, 9, 2],
    [24, 24, 21, 21, 21, 14, 14, 14, 15, 10, 10, 6, 6, 6],
    [22, 22, 19, 19, 14, 15, 18, 18, 11, 11, 7, 10, 5, 6],
    [23, 21, 21, 16, 16, 17, 11, 13, 10, 13, 6, 6, 6, 4],
  ][i];
  return (
    <svg viewBox="0 0 85 32" className="spark" aria-hidden="true">
      <path
        d={ys.map((y, j) => (j ? "L" : "M") + j * 6.5 + " " + y).join(" ")}
        fill="none"
        stroke="currentColor"
        pathLength="1"
        strokeWidth="1.7"
      />
    </svg>
  );
}
function App() {
  const [page, P] = useState(current),
    [demoMode, D] = useState(
      new URLSearchParams(location.search).get("demo") === "1",
    ),
    [snap, Snap] = useState<Snapshot>(),
    [status, S] = useState("Not configured"),
    [pending, H] = useState(false),
    [frozen, F] = useState<Snapshot>(),
    [range, R] = useState(24),
    [popup, U] = useState(""),
    [query, Q] = useState(""),
    [small, C] = useState(false),
    [expanded, setExpanded] = useState<Record<string, boolean>>({}),
    [mobile, M] = useState(false),
    [mode, V] = useState(false),
    [theme, T] = useState(stored("theme", "Obsidian")),
    [motion, A] = useState(stored("motion", "Standard")),
    [glass, G] = useState(stored("glass", "Frosted")),
    [density, Y] = useState(stored("layout", "Comfortable")),
    [perf, B] = useState(stored("performance", "Off"));
  const popupRef = useRef<HTMLDivElement>(null),
    opener = useRef<HTMLElement | null>(null);
  useEffect(() => {
    const go = () => {
      P(current());
      M(false);
      U("");
    };
    window.addEventListener("hashchange", go);
    return () => window.removeEventListener("hashchange", go);
  }, []);
  useEffect(() => {
    const visibility = () =>
      document.body.classList.toggle("hiddenpage", document.hidden);
    document.addEventListener("visibilitychange", visibility);
    return () => document.removeEventListener("visibilitychange", visibility);
  }, []);
  useEffect(() => {
    document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute("content", theme === "Arctic" ? "#f1f4f7" : "#080c14");
    Object.entries({
      theme,
      motion,
      glass,
      layout: density,
      performance: perf,
    }).forEach(([k, v]) => {
      document.documentElement.dataset[k] = v;
      localStorage.setItem("argus." + k, v);
    });
  }, [theme, motion, glass, density, perf]);
  useEffect(() => {
    const adapter = window.argusAdapter;
    Snap(undefined);
    F(undefined);
    H(false);
    if (demoMode || !adapter) {
      S("Not configured");
      return;
    }
    const ac = new AbortController();
    let unsub: (() => void) | undefined;
    S("Connecting");
    const update = (v: Snapshot) => {
      if (!ac.signal.aborted) {
        Snap(v);
        S(Date.now() - Date.parse(v.asOf) > 90000 ? "Stale" : "Connected");
      }
    };
    adapter
      .read(ac.signal)
      .then((v) => {
        if (!ac.signal.aborted) {
          update(v);
          unsub = adapter.subscribe?.(update, () => S("Disconnected"));
        }
      })
      .catch(() => {
        if (!ac.signal.aborted) S("Disconnected");
      });
    return () => {
      ac.abort();
      unsub?.();
    };
  }, [demoMode]);
  useEffect(() => {
    if (status !== "Connected" || !snap) return;
    const t = setTimeout(
      () => S("Stale"),
      Math.max(0, Date.parse(snap.asOf) + 90000 - Date.now()),
    );
    return () => clearTimeout(t);
  }, [status, snap]);
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault();
        U((v) => (v === "search" ? "" : "search"));
        Q("");
      }
      if (e.key === "Escape") {
        U("");
        M(false);
        V(false);
        if (document.fullscreenElement)
          void document.exitFullscreen().catch(() => {});
      }
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  useEffect(() => {
    if (!popup) return;
    opener.current = document.activeElement as HTMLElement;
    const root = popupRef.current;
    root?.querySelector<HTMLElement>("input,button")?.focus();
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Tab" || !root) return;
      const els = root.querySelectorAll<HTMLElement>("button,input,select");
      if (e.shiftKey && document.activeElement === els[0]) {
        e.preventDefault();
        els[els.length - 1]?.focus();
      } else if (
        !e.shiftKey &&
        document.activeElement === els[els.length - 1]
      ) {
        e.preventDefault();
        els[0]?.focus();
      }
    };
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("keydown", key);
      opener.current?.focus();
    };
  }, [popup]);
  const live = demoMode ? demo : snap,
    d = pending ? frozen : live;
  const go = (s: string) => {
    location.hash = slug(s);
    P(s);
    M(false);
    U("");
  };
  const toggleMode = () => {
    if (mode && document.fullscreenElement)
      void document.exitFullscreen().catch(() => {});
    if (!mode)
      void document.documentElement.requestFullscreen?.().catch(() => {});
    V(!mode);
    go("Overview");
  };
  const setDemo = (b: boolean) => {
    D(b);
    const u = new URL(location.href);
    if (b) u.searchParams.set("demo", "1");
    else u.searchParams.delete("demo");
    history.replaceState(null, "", u);
    U("");
  };
  const open = (s: string) => {
    Q("");
    U(s);
  };
  const group = groups.find((g) => g.items.some(([n]) => n === page))!.name;
  const option = (
    title: string,
    v: string,
    change: (s: string) => void,
    opts: string[],
  ) => (
    <label className="setting">
      {title}
      <select value={v} onChange={(e) => change(e.target.value)}>
        {opts.map((x) => (
          <option key={x}>{x}</option>
        ))}
      </select>
    </label>
  );
  const stats: [string, LucideIcon, number | undefined, string, string][] = [
    ["Security events", Activity, d?.counts?.events, "Event records", "lime"],
    [
      "Active incidents",
      Layers,
      d?.incidents?.filter((x) => x.stage !== "Resolved").length,
      "Unresolved incidents",
      "apricot",
    ],
    [
      "Suspicious events",
      TriangleAlert,
      d?.counts?.suspicious,
      "Flagged for review",
      "violet",
    ],
    [
      "Monitored endpoints",
      MonitorCheck,
      d?.counts?.endpoints,
      "Endpoint inventory",
      "blue",
    ],
  ];
  return (
    <div
      className={
        "app " +
        (small ? "collapsed " : "") +
        (mode ? "command " : "") +
        (mobile ? "mobileopen " : "")
      }
      style={
        {
          "--risk": {
            LOW: "var(--risk-low)",
            GUARDED: "var(--risk-guarded)",
            HIGH: "var(--risk-high)",
            CRITICAL: "var(--risk-critical)",
          }[d?.risk?.classification ?? "LOW"],
        } as React.CSSProperties
      }
    >
      {mobile && (
        <button
          className="scrim"
          aria-label="Close menu"
          onClick={() => M(false)}
        />
      )}
      <aside>
        <div className="brand">
          <Mark />
          <strong>ARGUS</strong>
          <button
            aria-label="Collapse navigation"
            className="collapse"
            onClick={() => {
              C(!small);
              M(false);
            }}
          >
            {small ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          </button>
        </div>
        <nav>
          {groups.map((g, index) => {
            const open = index === 0 || !!expanded[g.name];
            const id = "nav-" + slug(g.name);
            const GroupIcon = [LayoutDashboard, Globe, ShieldAlert, Settings][
              index
            ];
            return (
              <div className="navgroup" key={g.name}>
                {index === 0 ? (
                  <label>{g.name}</label>
                ) : (
                  <button
                    className="group-toggle"
                    aria-label={g.name}
                    title={g.name}
                    aria-expanded={open}
                    aria-controls={id}
                    onClick={() =>
                      setExpanded((previous) => ({
                        ...previous,
                        [g.name]: !previous[g.name],
                      }))
                    }
                  >
                    <GroupIcon size={16} className="group-icon" />
                    <span>{g.name}</span>
                    <ChevronRight className="disclosure" size={13} />
                  </button>
                )}
                <div
                  id={id}
                  className={index ? "nav-children" : undefined}
                  hidden={!open}
                >
                  {g.items.map(([s, I]) => (
                    <a
                      key={s}
                      title={s}
                      aria-label={s}
                      aria-current={s === page ? "page" : undefined}
                      href={"#" + slug(s)}
                      onClick={() => go(s)}
                    >
                      <I size={16} />
                      <span>{s}</span>
                      {s === page && <i />}
                    </a>
                  ))}
                </div>
              </div>
            );
          })}
        </nav>
        <button className="workspace" onClick={() => open("workspace")}>
          <span className="avatar">
            <Server size={16} />
          </span>
          <span>
            ARGUS workspace
            <small>{demoMode ? "Demonstration" : "Local console"}</small>
          </span>
          <ChevronDown size={13} />
        </button>
      </aside>
      <main>
        <header className="topbar">
          <button
            className="mobilemenu"
            aria-label="Menu"
            onClick={() => M(true)}
          >
            <Menu size={18} />
          </button>
          <div className="crumb">
            <span>{group}</span>
            <ChevronRight size={12} />
            {page}
          </div>
          <div className="tools">
            <button className="searchbtn" onClick={() => open("search")}>
              <Search size={15} />
              <span>Search console</span>
              <kbd>⌘ K</kbd>
            </button>
            <button
              title="Switch theme"
              aria-label="Switch theme"
              onClick={() => T(theme === "Obsidian" ? "Arctic" : "Obsidian")}
            >
              {theme === "Obsidian" ? <Sun size={16} /> : <Moon size={16} />}
            </button>
            <button
              title="Command Center Mode"
              aria-label="Command Center Mode"
              onClick={toggleMode}
            >
              {mode ? <Minimize size={16} /> : <Maximize size={16} />}
            </button>
            <button
              aria-label="Notifications"
              onClick={() => open("Notifications")}
            >
              <Bell size={16} />
            </button>
            <button
              className="profile"
              aria-label="Profile"
              onClick={() => open("Profile")}
            >
              <UserRound size={15} />
            </button>
          </div>
        </header>
        <div className="content" key={page}>
          <div className="sectionline">
            <span className="eyebrow">
              <i />
              {group}
            </span>
            <button className="datasource" onClick={() => open("workspace")}>
              {demoMode ? <FlaskConical size={12} /> : <Database size={12} />}{" "}
              {demoMode ? "Demo workspace" : status}
              <ChevronDown size={12} />
            </button>
          </div>
          <div className="titlebar">
            <div>
              <h1>{page === "Overview" ? "Security overview" : page}</h1>
              <p>
                {page === "Overview"
                  ? "Unified visibility across your security environment."
                  : ((
                      {
                        Settings: "Personalize your ARGUS console.",
                        "AI Investigator":
                          "Review evidence, investigation progress and findings.",
                        "Response Runbooks":
                          "Explore analyst-guided response procedures.",
                      } as Record<string, string>
                    )[page] ??
                    "Inspect available telemetry and recorded evidence.")}
              </p>
            </div>
            {page === "Overview" && (
              <div className="range">
                <Clock3 size={14} />
                <select
                  aria-label="Time range"
                  value={range}
                  onChange={(e) => R(+e.target.value)}
                >
                  {[6, 12, 24].map((i) => (
                    <option value={i} key={i}>
                      Last {i} hours
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>
          {d?.risk?.classification === "CRITICAL" && (
            <div role="alert" className="critical">
              Critical endpoint risk reported{" "}
              <button onClick={() => go("AI Investigator")}>Investigate</button>
            </div>
          )}
          {page === "Overview" ? (
            <>
              <section className="banner">
                <Terrain
                  arctic={theme === "Arctic"}
                  motion={motion}
                  performanceMode={perf === "On"}
                />
                <LiquidGlass
                  reduced={motion === "Reduced"}
                  lowPower={perf === "On"}
                />
                <div>
                  <div className="bannerlabel">
                    <Crosshair size={13} /> MONITORING ENVIRONMENT
                  </div>
                  <h2>{d?.endpoint ?? "No endpoint connected"}</h2>
                  <div className="bannermeta">
                    <Badge tone={demoMode ? "lime" : "neutral"}>
                      {demoMode ? "Demo snapshot" : status}
                    </Badge>
                    <span>
                      {d
                        ? "Snapshot · " + d.asOf.slice(11, 16) + " UTC"
                        : "Waiting for telemetry"}
                    </span>
                  </div>
                </div>
                <button
                  className="feed"
                  onClick={() => {
                    if (!pending) F(live);
                    H(!pending);
                  }}
                >
                  {pending ? <Play size={12} /> : <Pause size={12} />}{" "}
                  {pending ? "Resume feed" : "Pause feed"}
                </button>
              </section>
              <div className="stats">
                {stats.map(([t, I, v, sub, c], i) => (
                  <button
                    key={t}
                    className={"stat " + c}
                    onPointerMove={(event) => {
                      if (
                        event.pointerType !== "mouse" ||
                        motion === "Reduced" ||
                        perf === "On" ||
                        window.matchMedia("(prefers-reduced-motion: reduce)")
                          .matches
                      )
                        return;
                      const card = event.currentTarget,
                        rect = card.getBoundingClientRect();
                      card.style.setProperty(
                        "--glint-x",
                        event.clientX - rect.left + "px",
                      );
                      card.style.setProperty(
                        "--glint-y",
                        event.clientY - rect.top + "px",
                      );
                    }}
                    onClick={() =>
                      go(
                        [
                          "Log Intelligence",
                          "Incident Management",
                          "Threat Detection",
                          "Endpoint Security",
                        ][i],
                      )
                    }
                  >
                    <span className="statlabel">
                      <I size={16} />
                      {t}
                    </span>
                    <div>
                      <b>{v?.toLocaleString() ?? "—"}</b>
                      {demoMode && <Spark i={i} />}
                    </div>
                    <small>{d ? sub : "Unavailable"}</small>
                  </button>
                ))}
              </div>
              <div className="visualgrid">
                <ThreatCore data={d} />
                <Pulse data={d} range={range} />
              </div>
              <div className="below">
                <EventList data={d} go={go} />
                <AICore data={d} go={go} />
              </div>
              <div className="modulegrid">
                <Topology data={d} />
                <Rows
                  title="Response queue"
                  rows={[
                    [
                      "Awaiting approval",
                      d?.incidents
                        ? String(
                            d.incidents.filter(
                              (i) => i.stage === "Awaiting approval",
                            ).length,
                          )
                        : "—",
                    ],
                    ["Completed actions", "Unavailable"],
                    ["Failed actions", "Unavailable"],
                  ]}
                />
                <FileActivity data={d} />
                <Rows
                  title="Incident lifecycle"
                  rows={stages.map((s) => [
                    s,
                    d?.incidents
                      ? String(d.incidents.filter((i) => i.stage === s).length)
                      : "—",
                  ])}
                />
                <Rows
                  title="Security inventory"
                  rows={[
                    [
                      "Active connections",
                      String(d?.connections?.length ?? "—"),
                    ],
                    [
                      "AI investigations",
                      String(d?.counts?.investigations ?? "—"),
                    ],
                    [
                      "Resolved incidents",
                      d?.incidents
                        ? String(
                            d.incidents.filter((i) => i.stage === "Resolved")
                              .length,
                          )
                        : "—",
                    ],
                    ["Current threat risk", d?.risk?.classification ?? "—"],
                  ]}
                />
              </div>
            </>
          ) : page === "Settings" ? (
            <Panel title="Presentation settings" icon={SlidersHorizontal}>
              {option("Color theme", theme, T, ["Obsidian", "Arctic"])}
              {option("Glass intensity", glass, G, ["Frosted", "Solid"])}
              {option("Motion intensity", motion, A, [
                "Standard",
                "Subtle",
                "Reduced",
              ])}
              {option("Performance mode", perf, B, ["Off", "On"])}
              {option("Dashboard density", density, Y, [
                "Comfortable",
                "Compact",
              ])}
              <label className="setting">
                Viewing mode
                <button onClick={toggleMode}>Enter Command Center</button>
              </label>
            </Panel>
          ) : (
            <div className="modulegrid">
              <Modules
                key={page}
                name={page}
                data={d}
                adapter={demoMode ? undefined : window.argusAdapter}
              />
            </div>
          )}
          <div className="footnote">
            <span>ARGUS</span> Detect. Correlate. Investigate. Respond.
          </div>
        </div>
      </main>
      {popup && (
        <div
          className="backdrop"
          onMouseDown={(e) => e.target === e.currentTarget && U("")}
        >
          <div
            ref={popupRef}
            className="dialog"
            role="dialog"
            aria-modal="true"
            aria-label={popup}
          >
            <header>
              <h2>
                {popup === "search"
                  ? "Search console"
                  : popup === "workspace"
                    ? "Workspace source"
                    : popup}
              </h2>
              <button aria-label="Close" onClick={() => U("")}>
                <X size={16} />
              </button>
            </header>
            {popup === "search" ? (
              <>
                <input
                  autoFocus
                  placeholder="Search pages and recorded events…"
                  aria-label="Search pages and events"
                  value={query}
                  onChange={(e) => Q(e.target.value)}
                />
                <div className="results">
                  {all
                    .filter(([s]) =>
                      s.toLowerCase().includes(query.toLowerCase()),
                    )
                    .map(([s, I]) => (
                      <button key={s} onClick={() => go(s)}>
                        <I size={15} />
                        {s}
                        <ChevronRight size={14} />
                      </button>
                    ))}
                  {query &&
                    d?.events
                      ?.filter((e) =>
                        e.description
                          .toLowerCase()
                          .includes(query.toLowerCase()),
                      )
                      .map((e) => (
                        <div className="details" key={e.id}>
                          {e.description}
                          <small>
                            {e.id} · {e.detail}
                          </small>
                        </div>
                      ))}
                  {query &&
                    !all.some(([s]) =>
                      s.toLowerCase().includes(query.toLowerCase()),
                    ) &&
                    !d?.events?.some((e) =>
                      e.description.toLowerCase().includes(query.toLowerCase()),
                    ) && <p>No matches.</p>}
                </div>
              </>
            ) : popup === "workspace" ? (
              <div className="results">
                <button onClick={() => setDemo(false)}>
                  <Radio size={16} />
                  Live workspace{!demoMode && <Check size={14} />}
                </button>
                <button onClick={() => setDemo(true)}>
                  <FlaskConical size={16} />
                  Demonstration · sample data{demoMode && <Check size={14} />}
                </button>
              </div>
            ) : (
              <p>
                {popup === "Profile"
                  ? "Local analyst console. Identity provider unavailable."
                  : "Notification service unavailable."}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
