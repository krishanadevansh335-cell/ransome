import { useEffect, useState } from "react";
import { Cpu, MemoryStick, HardDrive, Network } from "lucide-react";
import type { Snapshot } from "./contracts";

const resources = [
  {
    key: "cpu",
    title: "CPU",
    icon: Cpu,
    unit: "%",
    limit: 100,
    color: "var(--series-net)",
  },
  {
    key: "ram",
    title: "Memory",
    icon: MemoryStick,
    unit: "GB",
    limit: 16,
    color: "var(--series-process)",
  },
  {
    key: "disk",
    title: "Disk I/O",
    icon: HardDrive,
    unit: "MB/s",
    limit: 80,
    color: "var(--series-file)",
  },
  {
    key: "network",
    title: "Network",
    icon: Network,
    unit: "Mb/s",
    limit: 100,
    color: "var(--series-system)",
  },
] as const;

// Time-indexed samples keep both views on the same synthetic timeline.
function sample(second: number, index: number) {
  const t = second % 86400;
  const seed = Math.sin((second + index * 971) * 12.9898) * 43758.5453;
  const noise = seed - Math.floor(seed);
  const burst = Math.max(0, Math.sin(t * 0.13 + index * 2)) ** 5;
  return [
    18 + 13 * noise + 42 * burst,
    6.5 + 0.7 * Math.sin(t * 0.06) + 0.12 * noise,
    3 + 8 * noise + 54 * burst,
    8 + 15 * noise + 60 * burst,
  ][index];
}
export function Performance({
  demo,
  paused,
  health,
}: {
  demo: boolean;
  paused: boolean;
  health?: Snapshot["health"];
}) {
  const [end, setEnd] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    if (!demo || paused) return;
    let timer: number | undefined;
    function sync() {
      window.clearInterval(timer);
      if (!document.hidden) {
        const update = () => setEnd(Math.floor(Date.now() / 1000));
        update();
        timer = window.setInterval(update, 1000);
      }
    }
    sync();
    document.addEventListener("visibilitychange", sync);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", sync);
    };
  }, [demo, paused]);
  return (
    <section className="performance" aria-label="Infrastructure health">
      <header>
        <h2>Infrastructure health</h2>
        <span>
          {demo
            ? paused
              ? "Demo · Paused"
              : "Demo · Last 60 seconds"
            : "Latest snapshot"}
        </span>
      </header>
      <div className="perf-grid">
        {resources.map(({ key, title, icon: Icon, unit, limit, color }, i) => {
          const values = demo
            ? Array.from({ length: 60 }, (_, j) => sample(end - 59 + j, i))
            : [];
          const points = values
            .map((v, j) => `${j * 4},${(62 - (v / limit) * 60).toFixed(2)}`)
            .join(" ");
          return (
            <article className="panel perf-card" key={key} style={{ color }}>
              <h3>
                <Icon size={16} />
                {title}
              </h3>
              <strong>
                {demo
                  ? values[59].toFixed(key === "cpu" ? 0 : 1)
                  : (health?.[key] ?? "—")}{" "}
                {demo && <small>{unit}</small>}
              </strong>
              {demo ? (
                <>
                  <svg
                    viewBox="0 0 236 64"
                    preserveAspectRatio="none"
                    aria-label={title + " simulated 60-second history"}
                    role="img"
                  >
                    <polygon
                      points={"0,64 " + points + " 236,64"}
                      fill="currentColor"
                      opacity=".13"
                    />
                    <polyline
                      points={points}
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.6"
                      vectorEffect="non-scaling-stroke"
                    />
                  </svg>
                  <footer>
                    <span>60 s ago</span>
                    <span>
                      Scale 0–{limit} {unit}
                    </span>
                  </footer>
                </>
              ) : (
                <p>History unavailable</p>
              )}
            </article>
          );
        })}
      </div>
    </section>
  );
}
