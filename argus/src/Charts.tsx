import { useEffect, useState } from "react";
import {
  Activity,
  Radar,
  ScanLine,
  ShieldCheck,
  Fingerprint,
  Cpu,
  Waves,
} from "lucide-react";
import type { Snapshot, Source } from "./contracts";
import { Panel } from "./Glass";
const colors = [
  "var(--series-file)",
  "var(--series-net)",
  "var(--series-process)",
  "var(--series-system)",
];
export const series: Source[] = ["Filesystem", "Network", "Process", "System"];
export function ThreatCore({ data }: { data?: Snapshot }) {
  const risk = data?.risk;
  return (
    <Panel
      title="ARGUS Threat Core"
      icon={Radar}
      action={<span className="micro">RISK ENGINE</span>}
      className="core"
    >
      <div className="radarbox">
        <svg
          viewBox="0 0 360 236"
          role="img"
          aria-label={"Risk score " + (risk?.score ?? "unavailable")}
        >
          <defs>
            <radialGradient id="light">
              <stop stopColor="#a9db61" stopOpacity=".11" />
              <stop offset="1" stopColor="#a9db61" stopOpacity="0" />
            </radialGradient>
            <pattern
              id="dots"
              width="10"
              height="10"
              patternUnits="userSpaceOnUse"
            >
              <circle cx="1" cy="1" r=".65" fill="#627968" />
            </pattern>
          </defs>
          <rect width="360" height="236" fill="url(#dots)" opacity=".42" />
          <g transform="translate(180 117)">
            <circle r="115" fill="url(#light)" />
            <g fill="none" stroke="var(--line)">
              <path d="M-170 0H170M0 -115V115" strokeDasharray="3 6" />
              {[57, 75, 88, 98, 103].map((r) => (
                <circle key={r} r={r} />
              ))}
            </g>
            {Array.from({ length: 100 }, (_, i) => (
              <path
                key={i}
                transform={"rotate(" + i * 3.6 + ")"}
                d={"M0 -99v" + (i % 5 === 0 ? 8 : 4)}
                stroke={i % 5 === 0 ? "#8c9a98" : "#526161"}
                strokeWidth="1"
              />
            ))}
            <circle
              r="82"
              fill="none"
              stroke="#96ccac"
              strokeWidth="4"
              opacity=".45"
              strokeDasharray="2 4"
            />
            <circle r="68" fill="none" stroke="var(--line)" strokeWidth="5" />
            {risk && (
              <circle
                r="68"
                transform="rotate(-90)"
                stroke="var(--risk)"
                strokeWidth="5"
                className="risk-arc"
                strokeDasharray={risk.score * 4.27 + " 428"}
                fill="none"
              />
            )}
            <g
              className="scanner"
              stroke="var(--accent)"
              fill="none"
              aria-hidden="true"
            >
              {risk && (
                <>
                  {Array.from({ length: 12 }, (_, i) => (
                    <path
                      key={i}
                      transform={`rotate(${-4 * i})`}
                      d="M73 0h29"
                      strokeWidth="6.5"
                      opacity={0.23 * (1 - i / 12)}
                    />
                  ))}
                  <path d="M73 0h32" strokeWidth="1.7" />
                  <circle cx="105" r="2" fill="var(--accent)" />
                </>
              )}
              <circle r="105" strokeDasharray="32 628" />
              <circle r="91" strokeDasharray="65 507" />
            </g>
            <text y="-22" className="gauge-label">
              RISK SCORE
            </text>
            <text y="21" className="gauge-value">
              {risk?.score ?? "—"}
            </text>
            <text y="42" className="gauge-level">
              {risk?.classification ?? "UNAVAILABLE"}
            </text>
          </g>
          <g className="scope-label">
            <text x="4" y="18">
              RG / 01
            </text>
            <text x="304" y="222">
              0—100
            </text>
          </g>
        </svg>
      </div>
      <div className="evidence">
        {[
          [
            Cpu,
            "ML probability",
            risk ? Math.round(risk.probability * 100) + "%" : "—",
          ],
          [Activity, "Filesystem", risk?.filesystem],
          [ScanLine, "System / VSS", risk?.system],
          [Fingerprint, "Honeypot", risk?.honeypot],
        ].map(([I, t, v]) => {
          const Icon = I as typeof Cpu;
          return (
            <div key={String(t)}>
              <span>
                <Icon size={13} />
                {String(t)}
              </span>
              <strong>{String(v ?? "—")}</strong>
            </div>
          );
        })}
      </div>
      <footer>
        <ShieldCheck size={13} />{" "}
        {risk ? "Risk assessment available" : "Awaiting risk assessment"}
      </footer>
    </Panel>
  );
}
function smooth(points: number[][]) {
  return points.reduce((p, [x, y], i) => {
    if (!i) return "M" + x + " " + y;
    const [a, b] = points[i - 1];
    return (
      p +
      " C" +
      (a + x) / 2 +
      " " +
      b +
      " " +
      (a + x) / 2 +
      " " +
      y +
      " " +
      x +
      " " +
      y
    );
  }, "");
}
export function Pulse({ data, range }: { data?: Snapshot; range: number }) {
  const [hidden, set] = useState<Source[]>([]),
    [hover, H] = useState<number | null>(null);
  const n = Math.min(48, range * 2),
    w = 560,
    h = 155;
  const hasPulse = series.every(
    (source) => (data?.pulse?.[source]?.length ?? 0) >= n,
  );
  const values = series.map(
    (s) => data?.pulse?.[s].slice(-n) ?? Array(n).fill(0),
  );
  const [playhead, setPlayhead] = useState<number | null>(null);
  useEffect(() => {
    setPlayhead(null);
    H(null);
  }, [range, data?.asOf]);
  useEffect(() => {
    if (playhead === null) return;
    const id = setTimeout(
      () => setPlayhead(playhead + 1 < n ? playhead + 1 : null),
      700,
    );
    return () => clearTimeout(id);
  }, [playhead, n]);
  const focusIndex = playhead ?? hover;
  const sums = Array.from({ length: n }, (_, i) =>
    values.reduce((a, v, j) => a + (hidden.includes(series[j]) ? 0 : v[i]), 0),
  );
  const max = Math.max(10, Math.ceil(Math.max(...sums) / 20) * 20),
    base = sums.map((x) => h * 0.5 + (x / max) * h * 0.45);
  const time = (i: number) =>
    data
      ? new Date(Date.parse(data.asOf) - (n - 1 - i) * 1800000)
          .toISOString()
          .slice(11, 16)
      : "—";
  return (
    <Panel
      title="Security Pulse"
      icon={Waves}
      action={
        <button
          className="micro"
          disabled={!hasPulse}
          onClick={() => setPlayhead(playhead === null ? 0 : null)}
        >
          {playhead === null ? "Replay history" : "Stop playback"}
        </button>
      }
      className="pulse"
    >
      <div className="pulseintro">
        <span className="big">
          {hasPulse ? sums.reduce((a, b) => a + b, 0).toLocaleString() : "—"}
        </span>
        <span>events in {range}h</span>
      </div>
      <div
        className="plot"
        tabIndex={0}
        aria-label="Chart. Use left and right arrows to inspect half-hour event counts."
        onKeyDown={(e) => {
          if (["ArrowRight", "ArrowLeft"].includes(e.key)) {
            e.preventDefault();
            H(
              Math.max(
                0,
                Math.min(
                  n - 1,
                  (hover ?? 0) + (e.key === "ArrowRight" ? 1 : -1),
                ),
              ),
            );
          }
        }}
        onBlur={() => H(null)}
        onMouseMove={(e) => {
          const rect = e.currentTarget.getBoundingClientRect();
          H(
            Math.max(
              0,
              Math.min(
                n - 1,
                Math.round(((e.clientX - rect.left) / rect.width) * (n - 1)),
              ),
            ),
          );
        }}
        onMouseLeave={() => H(null)}
      >
        <svg
          viewBox={"0 0 " + w + " " + h}
          preserveAspectRatio="none"
          role="img"
          aria-label="Centered streamgraph of event counts per 30 minutes"
        >
          <defs>
            {colors.map((c, i) => (
              <linearGradient key={c} id={"s" + i} x2="0" y2="1">
                <stop stopColor={c} />
                <stop offset="1" stopColor={c} stopOpacity=".48" />
              </linearGradient>
            ))}
          </defs>
          {Array.from({ length: 9 }, (_, i) => (
            <line
              key={i}
              x1={(i * w) / 8}
              x2={(i * w) / 8}
              y2={h}
              stroke="var(--line)"
              strokeDasharray="2 5"
            />
          ))}
          {[0.2, 0.5, 0.8].map((y) => (
            <line
              key={y}
              y1={y * h}
              y2={y * h}
              x2={w}
              stroke="var(--line)"
              strokeDasharray="2 5"
            />
          ))}
          {hasPulse &&
            values.map((v, j) => {
              if (hidden.includes(series[j])) return null;
              const lower = base.map((y, i) => [(i * w) / (n - 1), y]);
              const upper = base.map((y, i) => [
                (i * w) / (n - 1),
                (base[i] = y - (v[i] / max) * h * 0.9),
              ]);
              return (
                <path
                  key={j}
                  className="stream-layer"
                  d={
                    smooth(upper) +
                    " " +
                    smooth(lower.reverse()).replace("M", "L") +
                    " Z"
                  }
                  fill={"url(#s" + j + ")"}
                  stroke={colors[j]}
                  strokeWidth=".9"
                />
              );
            })}
          {focusIndex !== null && (
            <g
              className={
                playhead !== null ? "chart-cursor playing" : "chart-cursor"
              }
              style={{
                transform: `translateX(${(focusIndex * w) / (n - 1)}px)`,
              }}
              aria-hidden="true"
            >
              <rect
                x="-8"
                width="16"
                height={h}
                fill="var(--accent)"
                opacity=".10"
              />
              <line y2={h} stroke="var(--fg)" strokeDasharray="3 3" />
              <circle cy="5" r="3" fill="var(--accent)" />
            </g>
          )}
        </svg>
        {!hasPulse && <div className="chartempty">No telemetry connected</div>}
        {focusIndex !== null && hasPulse && (
          <output>
            {time(focusIndex)} UTC · {sums[focusIndex]} events
          </output>
        )}
      </div>
      <div className="axis">
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <span key={f}>{time(Math.round(f * (n - 1)))}</span>
        ))}
      </div>
      <div className="legend">
        {series.map((s, i) => (
          <button
            key={s}
            aria-pressed={!hidden.includes(s)}
            onClick={() =>
              set(
                hidden.includes(s)
                  ? hidden.filter((k) => k !== s)
                  : [...hidden, s],
              )
            }
          >
            <i style={{ background: colors[i] }} />
            {s}
          </button>
        ))}
      </div>
      <footer>
        <Activity size={13} /> Event counts per 30-minute interval
      </footer>
    </Panel>
  );
}
