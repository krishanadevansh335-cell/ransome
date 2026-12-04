import { apiClient } from "./api";

export interface FolderCheckStartResponse {
  session_id: string;
  directory: string;
  status: "STARTING" | "OBSERVING" | "COMPLETED" | "NO_ACTIVITY_OBSERVED" | "FAILED";
  duration_seconds: number;
  started_at: string;
  completed_at?: string | null;
  events_observed: number;
  feature_count: number;
  source: string;
  error?: string;
}

export interface FolderCheckResult {
  session_id: string;
  directory: string;
  status: "STARTING" | "OBSERVING" | "COMPLETED" | "NO_ACTIVITY_OBSERVED" | "FAILED";
  duration_seconds: number;
  started_at: string;
  completed_at?: string | null;
  events_observed: number;
  feature_count: number;
  features?: Record<string, any>;
  source: string;
  prediction?: {
    performed: boolean;
    classification: string;
    prediction: string;
    confidence: number;
    ransomware_probability: number;
    benign_probability: number;
    threshold: number;
    model: string;
    version: string;
    inference_ms?: number;
  };
  risk_decision?: {
    performed: boolean;
    risk_score: number;
    risk_level: string;
    decision: string;
  };
  alert?: {
    performed: boolean;
    alert_id: string;
    severity: string;
    risk_level: string;
    risk_score: number;
    decision: string;
    title: string;
    message: string;
    recommended_action: string;
    response?: any;
    reasons?: string[];
  };
  triage?: {
    ransomware_type: string;
    display_name: string;
    confidence: number;
    matched_indicators: string[];
    triage_source?: string;
  };
  rulebook?: {
    execution_id: string;
    session_id?: string | null;
    ransomware_type: string;
    display_name: string;
    status: "EXECUTING" | "COMPLETED" | "PENDING";
    automated: boolean;
    started_at: string;
    completed_at?: string | null;
    steps: Array<{
      step_id: string;
      phase: string;
      title: string;
      action: string;
      status: "PENDING" | "EXECUTING" | "COMPLETED";
      automated: boolean;
      executed_at?: string | null;
      result_summary?: string | null;
    }>;
    phases?: Record<string, Array<{ id: string; step: string; requires_approval: boolean }>>;
  };
  error?: string;
}

export interface StaticFileInspectionResult {
  inspection_type: string;
  filename: string;
  extension: string;
  size_bytes: number;
  sha256: string;
  entropy: number;
  static_assessment: string;
  risk_indication: string;
  is_suspicious_extension: boolean;
  is_executable: boolean;
  behavioral_ml_performed: boolean;
  reason: string;
  inspected_at: string;
  source: string;
  error?: string;
}

export interface ProtectedDirectoryUpdateResponse {
  status: "updated" | "error";
  previous_directory?: string;
  monitored_directory: string;
  active: boolean;
  error?: string;
}

/**
 * Start an isolated on-demand folder behavioral observation.
 */
export async function startFolderCheck(directory: string, durationSeconds = 30): Promise<FolderCheckStartResponse> {
  const res = await apiClient.post("/detection/folder/start", {
    directory,
    duration_seconds: durationSeconds,
  });
  return res.data;
}

/**
 * Poll or fetch the status/results of a folder check session.
 */
export async function getFolderCheckStatus(sessionId: string): Promise<FolderCheckResult> {
  const res = await apiClient.get(`/detection/folder/${encodeURIComponent(sessionId)}`);
  return res.data;
}

/**
 * Upload a single local file for safe static inspection (metadata, SHA-256, entropy).
 * NEVER EXECUTES THE FILE.
 */
export async function inspectStaticFile(file: File): Promise<StaticFileInspectionResult> {
  const formData = new FormData();
  formData.append("file", file, file.name);

  const res = await apiClient.post("/detection/file", formData, {
    headers: {
      "Content-Type": "multipart/form-data",
    },
  });
  return res.data;
}

/**
 * Update the continuous protected directory in Settings.
 */
export async function updateProtectedDirectory(directory: string): Promise<ProtectedDirectoryUpdateResponse> {
  try {
    const res = await apiClient.post("/monitoring/directory", { directory });
    return res.data;
  } catch (err: any) {
    // Fallback try root /settings with monitored_directories array
    try {
      const resFallback = await apiClient.post("/settings", { monitored_directories: [directory] });
      const active = Boolean(resFallback.data?.monitoring_enabled);
      const monitored_directory = resFallback.data?.monitored_directories?.[0] || directory;
      return {
        status: "updated",
        monitored_directory,
        active,
      };
    } catch (innerErr: any) {
      const errMsg = err.response?.data?.error || innerErr.response?.data?.error || err.message || "Failed to update protected directory";
      return {
        status: "error",
        monitored_directory: directory,
        active: false,
        error: errMsg,
      };
    }
  }
}

/**
 * Open native local desktop folder picker via safe backend helper.
 */
export async function browseLocalDirectory(): Promise<{ status: "selected" | "cancelled" | "error"; path?: string; directory?: string; error?: string }> {
  try {
    const res = await apiClient.post("/browse-directory");
    return res.data;
  } catch (err: any) {
    return {
      status: "error",
      error: err.response?.data?.error || err.message || "Folder picker unavailable",
    };
  }
}

