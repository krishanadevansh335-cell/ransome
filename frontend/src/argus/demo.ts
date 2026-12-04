import type { Snapshot, Source, Stage, Severity } from "./contracts";
const endpoint = "WS-ANALYST-01";
const descriptions = [
  "Unusual file rename sequence",
  "Outbound connection observed",
  "Process signature verified",
  "Behavioural window completed",
  "Protected directory modified",
  "New connection recorded",
];
const sources: Source[] = [
  "Filesystem",
  "Network",
  "Process",
  "System",
  "Filesystem",
  "Network",
];
const names = [
  "File activity anomaly",
  "Unrecognized network destination",
  "Protected directory change",
  "Endpoint evidence review",
  "File operation review",
];
const stages: Stage[] = [
  "Investigating",
  "Open",
  "Awaiting approval",
  "Resolved",
  "Resolved",
];
const levels: Severity[] = ["GUARDED", "GUARDED", "HIGH", "LOW", "LOW"];
export const demo: Snapshot = {
  health: {
    cpu: "24%",
    ram: "6.4 / 16 GB (40%)",
    disk: "Read 8.2 · Write 3.1 MB/s",
    network: "In 12.4 · Out 4.7 Mb/s",
    uptime: "3 days, 7 hours",
    database: "Connected · 8 ms",
    socket: "Connected",
    watchdog: "Monitoring",
    model: "Loaded",
    collector: "Healthy",
    ai: "Idle",
    backend: "Available · 42 ms",
    freshness: "2 seconds at snapshot",
    adapter: "Demo fixture",
  },
  investigation: { state: "Idle", references: [] },
  endpoint,
  asOf: "2026-12-04T14:32:00Z",
  risk: {
    score: 32,
    classification: "GUARDED",
    probability: 0.18,
    filesystem: "Elevated",
    system: "Normal",
    honeypot: "Clear",
  },
  counts: { events: 24816, suspicious: 18, endpoints: 12, investigations: 2 },
  events: descriptions.map((description, i) => ({
    id: "EV-" + (24816 - i),
    timestamp: new Date(
      Date.UTC(2026, 11, 4, 14, 31, 48 - i * 77),
    ).toISOString(),
    source: sources[i],
    description,
    severity: i === 0 ? "GUARDED" : "LOW",
    incident: i === 0 ? "INC-1042" : null,
    detail: [
      "Directory: /observations/documents · Operation: rename",
      "Protocol: TLS · Destination: 192.0.2.18",
      "Process: document-indexer · Signature: verified",
      "Window duration: 30 seconds",
      "Operation: modify · Sensor: filesystem",
      "Protocol: TCP · Destination: 192.0.2.52",
    ][i],
  })),
  incidents: names.map((name, i) => ({
    id: "INC-" + (1042 - i),
    name,
    stage: stages[i],
    severity: levels[i],
    endpoint,
    note: [
      "Review correlated file rename events.",
      "Review destination against approved services.",
      "Awaiting analyst review.",
      "Evidence reviewed.",
      "Review completed.",
    ][i],
  })),
  connections: [
    "192.0.2.18",
    "198.51.100.31",
    "192.0.2.52",
    "203.0.113.16",
  ].map((remote, i) => ({
    remote,
    protocol: i % 2 ? "TCP" : "TLS",
    process: ["browser", "sync-agent", "indexer", "updater"][i],
  })),
  files: { Created: 428, Modified: 714, Renamed: 68, Deleted: 42 },
  pulse: Object.fromEntries(
    sources
      .slice(0, 4)
      .map((s, j) => [
        s,
        Array.from({ length: 48 }, (_, i) =>
          Math.round(
            9 +
              5 * j +
              6 * Math.sin(i * 0.51 + j) ** 2 +
              7 * Math.cos(i * 0.24 + j) +
              18 * Math.exp(-((i - 13 - j) ** 2) / 9) +
              27 * Math.exp(-((i - 33 + j) ** 2) / 10),
          ),
        ),
      ]),
  ) as Snapshot["pulse"],
};
