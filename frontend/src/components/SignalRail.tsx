// Instrument Panel Editorial: the vertical signal rail carries time, state, and escalation through the monitoring canvas.
export default function SignalRail({ active = 0, labels = ["LIVE", "OBSERVE", "INFER", "ESCALATE"] }: any) {
  return <div className="signal-rail" aria-hidden="true"><div className="signal-rail-line" />{labels.map((label: string, index: number) => <div className={`signal-rail-step ${index <= active ? "active" : ""}`} key={label}><span>{String(index + 1).padStart(2, "0")}</span><i /><b>{label}</b></div>)}</div>;
}
