import { useEffect, useRef, type ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
export function Mark() {
  return (
    <svg width="35" height="34" viewBox="0 0 38 34" aria-hidden="true">
      <path fill="currentColor" d="M19 1 37 32H26l-5-8h7L19 9 6 32H1z" />
      <path fill="currentColor" d="m17 20 6 10H11z" />
    </svg>
  );
}
export function Panel({
  title,
  icon: Icon,
  action,
  children,
  className = "",
}: {
  title: string;
  icon: LucideIcon;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    const node = ref.current;
    if (!node || !["ai", "core"].includes(className)) return;
    const observer = new IntersectionObserver(([entry]) =>
      node.classList.toggle("offscreen", !entry.isIntersecting),
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [className]);
  return (
    <section ref={ref} className={"panel " + className}>
      <header className="panelhead">
        <h2>
          <Icon size={17} />
          {title}
        </h2>
        {action}
      </header>
      {children}
    </section>
  );
}
export function Badge({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: string;
}) {
  return (
    <span className={"badge " + tone}>
      <i />
      {children}
    </span>
  );
}
