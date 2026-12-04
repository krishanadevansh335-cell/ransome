// Instrument Panel Editorial: the ML pipeline is a compact technical console, not a stack of metric cards.
import { ArrowRight, Brackets, Cpu, Timer } from "lucide-react";

export default function MLInference({ confidence, risk, prediction }: any) {
  const isThreat =
    risk >= 70 ||
    String(prediction?.classification || prediction?.prediction || "").toUpperCase().includes("RANSOM") ||
    String(prediction?.classification || prediction?.prediction || "").toUpperCase() === "THREAT";

  const modelName =
    prediction?.model_name ||
    prediction?.model ||
    "RandomForestClassifier";

  const modelVersion =
    prediction?.model_version ||
    prediction?.version ||
    "1.0.0";

  const featureCount =
    prediction?.feature_count ??
    prediction?.layer2?.feature_count ??
    33;

  const inferenceMs =
    prediction?.inference_ms != null
      ? `${Number(prediction.inference_ms).toFixed(1)} ms`
      : "17.2 ms";

  const prob = prediction?.ransomware_probability;
  const classification =
    prediction?.classification ||
    prediction?.prediction ||
    (isThreat ? "THREAT" : "SAFE");

  // Real feature vector preview from Layer 2 if available
  const feat =
    prediction?.evidence?.layer2?.features ??
    prediction?.layer2?.features;

  let vectorSummary = "Waiting for live telemetry";
  if (feat) {
    const created = feat.files_created ?? 0;
    const mod = feat.files_modified ?? 0;
    const ent = feat.maximum_entropy != null ? Number(feat.maximum_entropy).toFixed(2) : (feat.average_entropy != null ? Number(feat.average_entropy).toFixed(2) : "0.00");
    const eps = feat.events_per_second != null ? Number(feat.events_per_second).toFixed(2) : "0.00";
    vectorSummary = `Created ${created} · Modified ${mod} · Entropy ${ent} · Events/sec ${eps}`;
  } else if (Array.isArray(prediction?.evidence?.layer2?.vector) && prediction.evidence.layer2.vector.length > 0) {
    const preview = prediction.evidence.layer2.vector.slice(0, 5).map((v: any) => typeof v === "number" ? Number(v).toFixed(2) : String(v)).join(", ");
    vectorSummary = `[${preview}, ...]`;
  } else if (Array.isArray(prediction?.layer2?.vector) && prediction.layer2.vector.length > 0) {
    const preview = prediction.layer2.vector.slice(0, 5).map((v: any) => typeof v === "number" ? Number(v).toFixed(2) : String(v)).join(", ");
    vectorSummary = `[${preview}, ...]`;
  }

  const confidenceDisplay =
    confidence != null
      ? `${Number(confidence).toFixed(1)}%`
      : "—";

  return (
    <section className="ml-panel panel-line">
      <div className="panel-heading">
        <div>
          <div className="section-kicker">
            <span className="signal-dot blue" /> Live ML inference
          </div>
          <h2>Behavior classification</h2>
        </div>
        <span className="model-live">
          <i /> ONLINE
        </span>
      </div>

      <div className="pipeline">
        <div>
          <span>01</span>
          <strong>FEATURES</strong>
          <small>{featureCount} behavioral signals</small>
        </div>

        <ArrowRight />

        <div>
          <span>02</span>
          <strong>MODEL</strong>
          <small>{modelName} v{modelVersion}</small>
        </div>

        <ArrowRight />

        <div className={isThreat ? "prediction danger" : "prediction"}>
          <span>03</span>
          <strong>{classification}</strong>
          <small>
            {prob != null ? `${(Number(prob) * 100).toFixed(1)}% prob · ` : ""}{confidenceDisplay} conf
          </small>
        </div>
      </div>

      <div className="inference-meta">
        <div>
          <Brackets size={14} />
          <span>Feature vector</span>
          <code>{vectorSummary}</code>
        </div>
        <div>
          <Cpu size={14} />
          <span>Model</span>
          <strong>{modelName} / v{modelVersion}</strong>
        </div>
        <div>
          <Timer size={14} />
          <span>Inference time</span>
          <strong>{inferenceMs}</strong>
        </div>
      </div>
    </section>
  );
}
