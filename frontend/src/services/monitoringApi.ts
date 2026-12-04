// Monitoring API service connecting React UI to Flask /api/monitoring endpoints.
import { apiClient } from "./api";
import { baseEvents, locations, behaviorMetrics } from "../data/mockData";

export function formatEventTime(timestamp?: string) {
  if (!timestamp) return "—";

  const normalized =
    timestamp.endsWith("Z") ||
    /[+-]\d{2}:\d{2}$/.test(timestamp)
      ? timestamp
      : `${timestamp}Z`;

  const date = new Date(normalized);

  if (Number.isNaN(date.getTime())) {
    return "—";
  }

  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export async function getMonitoringState(): Promise<any> {
  try {
    const res = await apiClient.get("/monitoring/state");
    return res.data;
  } catch (err) {
    return {
      source: "fallback",
      demo: false,
      error: true,
      host: "ENDPOINT-01",
      status: "unavailable",
      risk_score: null,
      confidence: null,
      stage: 0,
      classification: "BACKEND_UNAVAILABLE"
    };
  }
}

export async function getLiveEvents(limit = 50): Promise<any> {
  try {
    const res = await apiClient.get(`/monitoring/events?limit=${limit}`);
    const data = res.data;
    if (data && Array.isArray(data.events)) {
      data.events = data.events.map((evt: any) => ({
        ...evt,
        time: formatEventTime(evt.timestamp),
      }));
    }
    return data;
  } catch (err) {
    return {
      source: "fallback",
      demo: false,
      error: true,
      events: []
    };
  }
}


export async function getMonitoringMetrics(): Promise<any> {
  try {
    const res = await apiClient.get("/monitoring/metrics");
    return res.data;
  } catch (err) {
    return {
      source: "fallback",
      demo: false,
      error: true,
      metrics: []
    };
  }
}

export async function testDesktopNotification(): Promise<any> {
  try {
    const res = await apiClient.post("/notifications/test");
    return res.data;
  } catch (err: any) {
    return {
      status: "error",
      error: err.response?.data?.error || err.message || "Failed to trigger notification test."
    };
  }
}

export async function getMonitoredLocations(): Promise<any> {
  try {
    const res = await apiClient.get("/monitoring/locations");
    return res.data;
  } catch (err) {
    return {
      source: "fallback",
      demo: false,
      error: true,
      locations: []
    };
  }
}


export async function startMonitoring(directory?: string): Promise<any> {
  try {
    const res = await apiClient.post("/monitoring/start", { directory });
    return res.data;
  } catch (err: any) {
    return { status: "error", error: err.message || "Failed to start monitoring" };
  }
}

export async function stopMonitoring(): Promise<any> {
  try {
    const res = await apiClient.post("/monitoring/stop");
    return res.data;
  } catch (err: any) {
    return { status: "error", error: err.message || "Failed to stop monitoring" };
  }
}

export async function getSettings(): Promise<any> {
  try {
    const res = await apiClient.get("/monitoring/settings");
    return res.data;
  } catch (err) {
    return {
      monitoring_enabled: false,
      monitored_directories: ["monitoring/test_folder"],
      recent_monitored_directories: ["monitoring/test_folder"],
      detection_sensitivity: "BALANCED",
      notification_preference: "ALL",
      response_mode: "DETECT_ALERT_LOG_REPORT"
    };
  }
}


export async function updateSettings(settingsData: any): Promise<any> {
  try {
    const res = await apiClient.post("/monitoring/settings", settingsData);
    return res.data;
  } catch (err: any) {
    return { status: "error", error: err.message || "Failed to update settings" };
  }
}

export async function updateProtectedDirectory(directory: string): Promise<any> {
  try {
    const res = await apiClient.post("/monitoring/directory", { directory });
    return res.data;
  } catch (err: any) {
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
      return {
        status: "error",
        error: err.response?.data?.error || innerErr.response?.data?.error || err.message || "Failed to update protected directory",
      };
    }
  }
}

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


