// Instrument Panel Editorial: a threat state must take over the instrument, never hide in a tiny alert card.
import { AlertTriangle, ShieldCheck, X } from "lucide-react";

export default function ThreatState({ visible, onDismiss, risk, confidence }: any) {
  if (!visible) {
    return (
      <section className="threat-banner safe-banner" aria-live="polite">
        <div className="threat-banner-icon">
          <ShieldCheck size={24} />
        </div>
        <div>
          <div className="section-kicker">Threat detection state</div>
          <h2>SYSTEM SECURE</h2>
          <p>Continuous Watchdog filesystem telemetry indicates normal operational behavior.</p>
        </div>
        <span className="banner-meta">MONITORING ACTIVE</span>
      </section>
    );
  }

  return (
    <section className="threat-banner threat-banner-active" aria-live="assertive">
      <div className="threat-banner-icon">
        <AlertTriangle size={26} />
      </div>
      <div>
        <div className="section-kicker">Behavioral anomaly</div>
        <h2>RANSOMWARE ACTIVITY SUSPECTED</h2>
        <p>Behavior pattern crossed the detection threshold and requires investigation.</p>
      </div>
      <div className="threat-banner-stats">
        <span>Risk score <strong>{Math.round(risk || 0)} / 100</strong></span>
        <span>ML confidence <strong>{confidence || 0}%</strong></span>
      </div>
      {onDismiss && (
        <button className="banner-close" onClick={onDismiss} aria-label="Dismiss threat banner">
          <X size={18} />
        </button>
      )}
    </section>
  );
}

