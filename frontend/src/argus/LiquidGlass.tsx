import { useId, useMemo, useRef } from "react";
import { motion, useMotionValue, useReducedMotion } from "motion/react";

// Encode the surface normal in red and green for SVG's displacement filter.
function bevelMap(width: number, height: number, depth: number) {
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d")!;
  const pixels = ctx.createImageData(width, height),
    r = height / 2;
  for (let y = 0; y < height; y++)
    for (let x = 0; x < width; x++) {
      const dx = x + 0.5 - Math.max(r, Math.min(width - r, x + 0.5)),
        dy = y + 0.5 - r;
      const distance = Math.hypot(dx, dy),
        inset = r - distance;
      const bend =
        inset >= 0 && inset < depth
          ? Math.sin((Math.PI * (1 - inset / depth)) / 2)
          : 0;
      const i = (y * width + x) * 4;
      pixels.data[i] = 128 + (127 * bend * dx) / (distance || 1);
      pixels.data[i + 1] = 128 + (127 * bend * dy) / (distance || 1);
      pixels.data[i + 3] = 255;
    }
  ctx.putImageData(pixels, 0, 0);
  return canvas.toDataURL();
}

export function LiquidGlass({
  shape = "circle",
  scale = 48,
  aberration = 14,
  bevelDepth = 37,
  frost = 0.4,
  tint = 0.12,
  reduced = false,
  lowPower = false,
}: {
  shape?: "circle" | "pill";
  scale?: number;
  aberration?: number;
  bevelDepth?: number;
  frost?: number;
  tint?: number;
  reduced?: boolean;
  lowPower?: boolean;
}) {
  const id = "lens-" + useId().replace(/[^\w-]/g, "");
  const rail = useRef<HTMLDivElement>(null),
    x = useMotionValue(0),
    y = useMotionValue(0);
  const quiet = useReducedMotion() || reduced || lowPower;
  const height = 72,
    width = shape === "pill" ? 112 : 72;
  const map = useMemo(
    () => bevelMap(width, height, Math.min(height / 2, bevelDepth)),
    [width, height, bevelDepth],
  );
  return (
    <div ref={rail} className="lens-rail">
      <svg
        width="0"
        height="0"
        aria-hidden="true"
        style={{ position: "absolute" }}
      >
        <defs>
          <filter
            id={id}
            x="0"
            y="0"
            width="100%"
            height="100%"
            colorInterpolationFilters="sRGB"
          >
            <feImage
              href={map}
              width="100%"
              height="100%"
              preserveAspectRatio="none"
              result="normals"
            />
            <feDisplacementMap
              in="SourceGraphic"
              in2="normals"
              scale={scale + aberration * 0.2}
              xChannelSelector="R"
              yChannelSelector="G"
              result="red"
            />
            <feColorMatrix
              in="red"
              values="1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0"
              result="r"
            />
            <feDisplacementMap
              in="SourceGraphic"
              in2="normals"
              scale={scale}
              xChannelSelector="R"
              yChannelSelector="G"
              result="green"
            />
            <feColorMatrix
              in="green"
              values="0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0"
              result="g"
            />
            <feDisplacementMap
              in="SourceGraphic"
              in2="normals"
              scale={scale - aberration * 0.2}
              xChannelSelector="R"
              yChannelSelector="G"
            />
            <feColorMatrix values="0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0" />
            <feBlend in2="g" mode="screen" />
            <feBlend in2="r" mode="screen" />
          </filter>
        </defs>
      </svg>
      <motion.div
        className="glass-lens"
        tabIndex={0}
        role="group"
        aria-label="Glass lens. Drag or use arrow keys to move."
        title="Drag lens · arrow keys to move"
        drag
        dragConstraints={rail}
        dragElastic={quiet ? 0 : 0.1}
        dragMomentum={false}
        whileDrag={quiet ? undefined : { scale: 1.04 }}
        style={{
          x,
          y,
          width,
          height,
          borderRadius: height / 2,
          backgroundColor: `rgb(255 255 255 / ${tint})`,
          backdropFilter: lowPower ? "none" : `url(#${id}) blur(${frost}px)`,
        }}
        onKeyDown={(e: any) => {
          const bounds = rail.current?.getBoundingClientRect(),
            box = e.currentTarget.getBoundingClientRect();
          if (
            !bounds ||
            !["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)
          )
            return;
          e.preventDefault();
          x.set(
            x.get() +
              Math.max(
                bounds.left - box.left,
                Math.min(
                  bounds.right - box.right,
                  e.key === "ArrowRight" ? 8 : e.key === "ArrowLeft" ? -8 : 0,
                ),
              ),
          );
          y.set(
            y.get() +
              Math.max(
                bounds.top - box.top,
                Math.min(
                  bounds.bottom - box.bottom,
                  e.key === "ArrowDown" ? 8 : e.key === "ArrowUp" ? -8 : 0,
                ),
              ),
          );
        }}
      />
    </div>
  );
}
