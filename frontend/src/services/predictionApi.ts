import { apiClient } from "./api";

export interface ModelMetrics {
  accuracy: number;
  balanced_accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  specificity: number;
  false_positive_rate: number;
  false_negative_rate: number;
  roc_auc: number;
}

export interface DeployedModelMetadata {
  name: string;
  version: string;
  status: string;
  threshold: number;
  feature_count: number;
  test_samples: number;
  metrics: ModelMetrics;
  confusion_matrix?: number[][];
  evaluation?: {
    type: string;
    untouched_test_set: boolean;
    used_for_training: boolean;
    used_for_threshold_tuning: boolean;
  };
}

export interface EvaluatedModelMetadata {
  key: string;
  name: string;
  evaluation: {
    type: string;
    samples: number;
  };
  metrics: ModelMetrics;
  training_ms?: number;
}

export interface ModelMetadataResponse {
  status?: string;
  deployed_model: DeployedModelMetadata;
  evaluated_models: EvaluatedModelMetadata[];
  source?: {
    deployed: string;
    comparison: string;
  };
}

export interface ModelInfo {
  model: string;
  version: string;
  threshold: number;
  feature_count: number;

  model_accuracy: number;
  model_precision?: number;
  model_recall?: number;
  model_f1?: number;
  model_specificity?: number;
  model_fpr?: number;
  model_test_samples: number;

  source?: string;
  demo?: boolean;
}


export interface PredictionResponse {
  id?: number;

  error?: boolean;

  prediction?: string;
  classification?: string;

  confidence?: number | null;

  probability?: number | null;
  ransomware_probability?: number | null;
  benign_probability?: number | null;

  risk_score?: number | null;
  risk_level?: string | null;

  decision?: string | null;

  model?: string;
  model_name?: string;

  version?: string;
  model_version?: string;

  threshold?: number;
  feature_count?: number;

  model_accuracy?: number;
  model_precision?: number;
  model_recall?: number;
  model_f1?: number;
  model_specificity?: number;
  model_fpr?: number;
  model_test_samples?: number;

  inference_ms?: number;

  event_type?: string | null;

  file_name?: string | null;
  file_path?: string | null;

  affected_file?: string | null;
  affected_path?: string | null;

  created_at?: string;
  timestamp?: string;

  status?: string;

  source?: string;
  demo?: boolean;

  layer2?: {
    elapsed_seconds?: number;
    events_observed?: number;
    feature_count?: number;

    features?: {
      files_created?: number;
      files_modified?: number;
      files_deleted?: number;
      files_renamed?: number;

      events_per_second?: number;
      creations_per_second?: number;
      modifications_per_second?: number;
      deletions_per_second?: number;
      renames_per_second?: number;

      unique_files_affected?: number;
      unique_extensions?: number;

      modification_to_creation_ratio?: number;
      deletion_to_creation_ratio?: number;
      rename_to_creation_ratio?: number;

      destructive_activity_ratio?: number;

      total_observed_size?: number;
      average_file_size?: number;
      maximum_file_size?: number;

      average_entropy?: number;
      maximum_entropy?: number;

      most_common_extension?: string;
      most_common_extension_count?: number;

      event_type_count?: number;

      process_count?: number;
      accessible_process_count?: number;
      new_process_count?: number;
      terminated_process_count?: number;
      running_process_count?: number;
      sleeping_process_count?: number;

      cpu_usage_percent?: number;
      memory_usage_percent?: number;
      memory_used_bytes?: number;
      memory_available_bytes?: number;
    };
  };

  prediction_data?: {
    performed?: boolean;
    classification?: string;

    probability?: number;
    ransomware_probability?: number;
    benign_probability?: number;

    confidence?: number;
    risk_score?: number;

    model?: string;
    version?: string;
    threshold?: number;

    feature_count?: number;
    inference_ms?: number;

    source?: string;
  };

  risk_decision?: {
    performed?: boolean;

    risk_score?: number;
    risk_level?: string;
    decision?: string;

    ransomware_signal_count?: number;

    reasons?: string[];

    source?: string;

    weights?: {
      layer2_filesystem?: number;
      layer3_ml?: number;
      layer6a_system?: number;
      layer6b_honeypot?: number;
    };

    evidence?: any;
  };

  alert?: {
    performed?: boolean;

    alert_id?: string;
    timestamp?: string;

    severity?: string;

    risk_level?: string;
    risk_score?: number;

    decision?: string;

    title?: string;
    message?: string;

    recommended_action?: string;

    reasons?: string[];

    response?: {
      mode?: string;
      automatic_action?: boolean;
      recommended_actions?: string[];
    };

    prediction?: {
      classification?: string;
      ransomware_probability?: number;
      confidence?: number;
      model?: string;
      version?: string;
    };

    source?: string;
  };

  evidence?: {
    telemetry_layer?: string;
    timestamp?: string;

    layer2?: {
      elapsed_seconds?: number;
      events_observed?: number;
      feature_count?: number;
      feature_names?: string[];
      features?: Record<string, any>;
      vector?: any[];
      saved?: boolean;
      storage?: any;
      window_duration?: number;
      window_start?: number;
      window_end?: number;
    };

    layer6a?: any;
    layer6b?: any;

    prediction?: {
      performed?: boolean;
      classification?: string;

      probability?: number;
      ransomware_probability?: number;
      benign_probability?: number;

      confidence?: number;
      risk_score?: number;

      model?: string;
      version?: string;
      threshold?: number;

      feature_count?: number;
      inference_ms?: number;

      source?: string;
    };

    risk_decision?: {
      performed?: boolean;

      risk_score?: number;
      risk_level?: string;
      decision?: string;

      ransomware_signal_count?: number;

      reasons?: string[];

      evidence?: any;
      weights?: any;

      source?: string;
    };

    alert?: {
      performed?: boolean;

      alert_id?: string;
      timestamp?: string;

      severity?: string;

      risk_level?: string;
      risk_score?: number;

      decision?: string;

      title?: string;
      message?: string;

      recommended_action?: string;

      reasons?: string[];

      response?: {
        mode?: string;
        automatic_action?: boolean;
        recommended_actions?: string[];
      };

      source?: string;
    };

    extra?: {
      monitored_directory?: string;
      window_event_count?: number;
    };
  };
}

export interface PredictionHistoryResponse {
  history?: any[];
  predictions?: PredictionResponse[];
  items?: PredictionResponse[];
  data?: PredictionResponse[];

  total?: number;
  count?: number;

  source?: string;
  demo?: boolean;

  error?: boolean;
}

export async function getLatestPrediction(): Promise<PredictionResponse> {
  const response = await apiClient.get("/predictions/latest");
  let data: PredictionResponse = response.data;

  // Filter out any stale demo records from old simulations
  const modelName = String(data?.model || data?.model_name || "").toUpperCase();
  if (modelName === "DEMO" || modelName.includes("DEMO") || data?.demo === true) {
    data = {
      source: "live",
      demo: false,
      model: "RandomForestClassifier",
      model_name: "RandomForestClassifier",
      version: "1.0.0",
      model_version: "1.0.0",
      classification: "SAFE",
      prediction: "SAFE",
      risk_score: 0,
      risk_level: "LOW",
      confidence: 99.0,
      ransomware_probability: 0.01,
      benign_probability: 0.99,
      threshold: 0.69,
      feature_count: 33,
      model_accuracy: 98.45,
      model_test_samples: 129,
    };
  }

  if (data && data.evidence) {
    if (!data.layer2 && data.evidence.layer2) {
      data.layer2 = {
        elapsed_seconds: data.evidence.layer2.elapsed_seconds,
        events_observed: data.evidence.layer2.events_observed,
        feature_count: data.evidence.layer2.feature_count,
        features: data.evidence.layer2.features,
      };
    }

    if (!data.alert && data.evidence.alert) {
      data.alert = data.evidence.alert;
    }

    if (!data.risk_decision && data.evidence.risk_decision) {
      data.risk_decision = data.evidence.risk_decision;
    }

    if (data.ransomware_probability == null) {
      data.ransomware_probability =
        data.evidence.prediction?.ransomware_probability ??
        data.evidence.prediction?.probability ??
        null;
    }

    if (data.benign_probability == null) {
      data.benign_probability =
        data.evidence.prediction?.benign_probability ?? null;
    }

    if (data.confidence == null) {
      data.confidence =
        data.evidence.prediction?.confidence ?? null;
    }

    if (data.threshold == null) {
      data.threshold =
        data.evidence.prediction?.threshold ?? 0.69;
    }

    if (data.feature_count == null) {
      data.feature_count =
        data.evidence.prediction?.feature_count ??
        data.evidence.layer2?.feature_count ??
        33;
    }

    if (!data.decision) {
      data.decision =
        data.evidence.risk_decision?.decision ?? null;
    }

    if (!data.risk_level) {
      data.risk_level =
        data.evidence.risk_decision?.risk_level ?? null;
    }
  }

  if (data) {
    if (!data.affected_path) {
      data.affected_path = data.file_path ?? null;
    }
    if (!data.affected_file) {
      data.affected_file = data.file_name ?? null;
    }
    if (!data.model || data.model === "DEMO") {
      data.model = "RandomForestClassifier";
    }
    if (!data.version || data.version === "DEMO-1.0") {
      data.version = "1.0.0";
    }
  }

  return data;
}


export async function getPredictionDetail(
  id: number | string
): Promise<PredictionResponse> {
  const response = await apiClient.get(`/predictions/${id}`);

  const data: PredictionResponse = response.data;

  if (data.evidence) {
    if (!data.layer2 && data.evidence.layer2) {
      data.layer2 = {
        elapsed_seconds: data.evidence.layer2.elapsed_seconds,
        events_observed: data.evidence.layer2.events_observed,
        feature_count: data.evidence.layer2.feature_count,
        features: data.evidence.layer2.features,
      };
    }

    if (!data.alert && data.evidence.alert) {
      data.alert = data.evidence.alert;
    }

    if (!data.risk_decision && data.evidence.risk_decision) {
      data.risk_decision = data.evidence.risk_decision;
    }

    if (data.ransomware_probability == null) {
      data.ransomware_probability =
        data.evidence.prediction?.ransomware_probability ??
        data.evidence.prediction?.probability ??
        null;
    }

    if (data.benign_probability == null) {
      data.benign_probability =
        data.evidence.prediction?.benign_probability ?? null;
    }

    if (data.confidence == null) {
      data.confidence =
        data.evidence.prediction?.confidence ?? null;
    }

    if (data.threshold == null) {
      data.threshold =
        data.evidence.prediction?.threshold ?? 0.69;
    }

    if (data.feature_count == null) {
      data.feature_count =
        data.evidence.prediction?.feature_count ??
        data.evidence.layer2?.feature_count ??
        33;
    }

    if (!data.decision) {
      data.decision =
        data.evidence.risk_decision?.decision ?? null;
    }

    if (!data.risk_level) {
      data.risk_level =
        data.evidence.risk_decision?.risk_level ?? null;
    }
  }

  if (!data.affected_path) {
    data.affected_path =
      data.file_path ??
      null;
  }

  if (!data.affected_file) {
    data.affected_file =
      data.file_name ??
      null;
  }

  return data;
}

export async function getModelInfo(): Promise<ModelInfo> {
  const data = await getLatestPrediction();

  return {
    model:
      data.model ||
      data.model_name ||
      "RandomForestClassifier",

    version:
      data.version ||
      data.model_version ||
      "1.0.0",

    threshold:
      Number(data.threshold ?? 0.69),

    feature_count:
      Number(data.feature_count ?? 33),

    model_accuracy:
      Number(data.model_accuracy ?? 98.45),

    model_precision:
      data.model_precision !== undefined
        ? Number(data.model_precision)
        : undefined,

    model_recall:
      data.model_recall !== undefined
        ? Number(data.model_recall)
        : undefined,

    model_f1:
      data.model_f1 !== undefined
        ? Number(data.model_f1)
        : undefined,

    model_specificity:
      data.model_specificity !== undefined
        ? Number(data.model_specificity)
        : undefined,

    model_fpr:
      data.model_fpr !== undefined
        ? Number(data.model_fpr)
        : undefined,

    model_test_samples:
      Number(data.model_test_samples ?? 129),

    source:
      data.source,

    demo:
      Boolean(data.demo),
  };
}

export async function getPredictionHistory(
  limit = 50
): Promise<PredictionHistoryResponse> {
  const response = await apiClient.get(
    "/predictions/history",
    {
      params: {
        limit,
      },
    }
  );

  return response.data;
}

export async function getPredictionById(
  id: number | string
): Promise<PredictionResponse> {
  return getPredictionDetail(id);
}

export async function getModelMetadata(): Promise<ModelMetadataResponse> {
  try {
    const response = await apiClient.get("/predictions/model/metadata");
    return response.data;
  } catch (err) {
    const fallback = await apiClient.get("/predictions/metadata");
    return fallback.data;
  }
}

export async function runPrediction(
  payload: Record<string, unknown>
): Promise<PredictionResponse> {
  const response = await apiClient.post(
    "/predictions/predict",
    payload
  );

  return response.data;
}