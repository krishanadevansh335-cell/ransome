import { useEffect, useRef } from "react";
import { useDialKit } from "dialkit";

const glyphs = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ<>*+-#$=";
export function MatrixTrail({
  still,
  light,
}: {
  still: boolean;
  light: boolean;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  const {
    fontSize,
    radius,
    fade,
    color,
    scramble,
    ambient,
    rain,
    rainSpeed,
    rainGlow,
  } = useDialKit("Matrix Trail", {
    fontSize: 14,
    radius: 56,
    fade: 900,
    color: "#3b82f6",
    scramble: true,
    ambient: 6,
    rain: 0.1,
    rainSpeed: 12,
    rainGlow: 0.45,
  });
  useEffect(() => {
    const canvas = ref.current,
      ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;
    const base = document.createElement("canvas"),
      bg = base.getContext("2d")!;
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");
    const step = Math.round(fontSize * 1.5);
    const lit = new Map<number, { at: number; strength: number }>();
    let cols = 1,
      rows = 1,
      frame = 0,
      elapsed = 0,
      last = 0;
    const glyph = (index: number) =>
      glyphs[Math.abs(Math.imul(index + 19, 2654435761) >>> 8) % glyphs.length];
    function draw(now: number) {
      if (!canvas || !ctx) return;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(base, 0, 0);
      ctx.font = fontSize + "px monospace";
      ctx.fillStyle = color;
      ctx.strokeStyle = color;
      if (!still && !reduced.matches) {
        for (let i = 0; i < Math.ceil(cols * rain); i++) {
          const x = ((i * 37 + 7) % cols) * step,
            head =
              ((((elapsed * rainSpeed) / 1000) * (0.72 + (i % 5) * 0.12) +
                i * 173) %
                (canvas.height + 90)) -
              70;
          ctx.globalAlpha = rainGlow * 0.45;
          ctx.beginPath();
          ctx.moveTo(x + 4, head - 38);
          ctx.lineTo(x + 4, head);
          ctx.stroke();
          for (let j = 0; j < 4; j++) {
            ctx.globalAlpha = rainGlow * (1 - j / 4);
            ctx.fillText(
              glyph(i + Math.floor(head / step) - j),
              x,
              Math.floor(head / step) * step - j * step,
            );
          }
        }
        for (const [key, spot] of Array.from(lit.entries())) {
          const life = 1 - (now - spot.at) / fade;
          if (life <= 0) {
            lit.delete(key);
            continue;
          }
          ctx.globalAlpha = life * spot.strength * 0.85;
          ctx.fillText(
            glyph(key + (scramble ? Math.floor((now - spot.at) / 100) : 0)),
            (key % cols) * step,
            Math.floor(key / cols) * step + fontSize,
          );
        }
      }
      ctx.globalAlpha = 1;
    }
    function tick(now: number) {
      if (now - last >= 40) {
        elapsed += last ? Math.min(now - last, 100) : 0;
        last = now;
        draw(now);
      }
      frame = requestAnimationFrame(tick);
    }
    function sync() {
      cancelAnimationFrame(frame);
      last = 0;
      lit.clear();
      draw(performance.now());
      if (!still && !reduced.matches && !document.hidden)
        frame = requestAnimationFrame(tick);
    }
    function resize() {
      if (!canvas) return;
      canvas.width = base.width = innerWidth;
      canvas.height = base.height = innerHeight;
      cols = Math.ceil(innerWidth / step);
      rows = Math.ceil(innerHeight / step);
      bg.font = fontSize + "px monospace";
      bg.fillStyle = light ? "#173d61" : "#c7d8e9";
      bg.globalAlpha = ambient / 100;
      for (let i = 0; i < cols * rows; i++)
        if (i % 7 !== 0)
          bg.fillText(
            glyph(i),
            (i % cols) * step,
            Math.floor(i / cols) * step + fontSize,
          );
      sync();
    }
    function move(e: PointerEvent) {
      if (still || reduced.matches || document.hidden) return;
      const now = performance.now();
      for (
        let y = Math.max(0, Math.floor((e.clientY - radius) / step));
        y < Math.min(rows, (e.clientY + radius) / step);
        y++
      )
        for (
          let x = Math.max(0, Math.floor((e.clientX - radius) / step));
          x < Math.min(cols, (e.clientX + radius) / step);
          x++
        ) {
          const strength =
            1 -
            Math.hypot(
              x * step + fontSize / 2 - e.clientX,
              y * step + fontSize / 2 - e.clientY,
            ) /
              radius;
          if (strength > 0) lit.set(y * cols + x, { at: now, strength });
        }
    }
    resize();
    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", move, { passive: true });
    document.addEventListener("visibilitychange", sync);
    reduced.addEventListener("change", sync);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("resize", resize);
      window.removeEventListener("pointermove", move);
      document.removeEventListener("visibilitychange", sync);
      reduced.removeEventListener("change", sync);
    };
  }, [
    fontSize,
    radius,
    fade,
    color,
    scramble,
    ambient,
    rain,
    rainSpeed,
    rainGlow,
    still,
    light,
  ]);
  return <canvas ref={ref} className="matrix-trail" aria-hidden="true" />;
}
