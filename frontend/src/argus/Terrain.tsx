import { useEffect, useRef } from "react";

/** Decorative contour field, independent of sensor and playback state. */
export function Terrain({
  arctic,
  motion,
  performanceMode,
}: {
  arctic: boolean;
  motion: string;
  performanceMode: boolean;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    const preference = matchMedia("(prefers-reduced-motion: reduce)");
    const columns = 89,
      rows = 34;
    const mesh = new Float32Array(rows * columns);
    let phase = 0,
      frame = 0,
      previous = 0,
      visible = false;
    function paint() {
      if (!ctx || !canvas) return;
      ctx.setTransform(canvas.width / 640, 0, 0, canvas.height / 170, 0, 0);
      ctx.clearRect(0, 0, 640, 170);
      const colors = ctx.createLinearGradient(0, 0, 640, 0);
      colors.addColorStop(0, "rgba(111,176,208,0)");
      colors.addColorStop(
        0.3,
        arctic ? "rgba(37,104,138,.6)" : "rgba(114,184,215,.56)",
      );
      colors.addColorStop(
        0.6,
        arctic ? "rgba(44,108,142,.91)" : "rgba(166,224,238,.95)",
      );
      colors.addColorStop(
        1,
        arctic ? "rgba(72,88,155,.76)" : "rgba(135,155,223,.8)",
      );
      const crest = 300 + 65 * Math.sin(phase * 0.55);
      for (let r = 0; r < rows; r++) {
        const z = r / (rows - 1);
        ctx.beginPath();
        for (let c = 0; c < columns; c++) {
          const x = (c * 640) / (columns - 1);
          const summit = (x - crest - 90 * z) / 97;
          const y =
            96 +
            62 * z -
            78 * Math.exp(-summit * summit) +
            18 * Math.sin(x * 0.013 + phase + z * 3.8) +
            6 * Math.cos(x * 0.024 - phase * 0.65 + z * 2.8);
          mesh[r * columns + c] = y;
          if (c === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = colors;
        ctx.lineWidth = r % 8 === 0 ? 1.45 : 0.8;
        ctx.globalAlpha = 0.68 + 0.28 * Math.cos(r * 0.26 - phase);
        ctx.stroke();
      }
      ctx.globalAlpha = 0.19;
      ctx.lineWidth = 0.65;
      for (let c = 2; c < columns; c += 4) {
        ctx.beginPath();
        const x = (c * 640) / (columns - 1);
        for (let r = 0; r < rows; r++) {
          const y = mesh[r * columns + c];
          if (!r) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();
      }
      ctx.globalAlpha = 1;
    }
    function tick(now: number) {
      if (!previous) previous = now;
      const dt = now - previous;
      if (dt >= 1000 / 24) {
        phase +=
          Math.min(dt, 100) * 0.001 * (motion === "Subtle" ? 0.18 : 0.52);
        previous = now;
        paint();
      }
      frame = requestAnimationFrame(tick);
    }
    function sync() {
      cancelAnimationFrame(frame);
      previous = 0;
      if (
        visible &&
        !document.hidden &&
        !preference.matches &&
        motion !== "Reduced" &&
        !performanceMode
      )
        frame = requestAnimationFrame(tick);
    }
    const size = new ResizeObserver(() => {
      const box = canvas.getBoundingClientRect();
      const scale = Math.min(devicePixelRatio, 1.5);
      canvas.width = Math.max(1, Math.round(box.width * scale));
      canvas.height = Math.max(1, Math.round(box.height * scale));
      paint();
    });
    const viewport = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      sync();
    });
    size.observe(canvas);
    viewport.observe(canvas);
    preference.addEventListener("change", sync);
    document.addEventListener("visibilitychange", sync);
    return () => {
      cancelAnimationFrame(frame);
      size.disconnect();
      viewport.disconnect();
      preference.removeEventListener("change", sync);
      document.removeEventListener("visibilitychange", sync);
    };
  }, [arctic, motion, performanceMode]);
  return <canvas className="terrain" ref={ref} aria-hidden="true" />;
}
