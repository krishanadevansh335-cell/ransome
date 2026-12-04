// Report API service connecting React UI to Flask /api/reports endpoints.
import { apiClient } from "./api";

export async function getReports(): Promise<any> {
  try {
    const res = await apiClient.get("/reports");
    return res.data;
  } catch (err) {
    return {
      source: "demo-fallback",
      demo: true,
      error: true,
      reports: []
    };
  }
}

export async function getIncidentReport(id: string): Promise<any> {
  try {
    const res = await apiClient.get(`/reports/${id}`);
    return res.data;
  } catch (err) {
    return {
      source: "demo-fallback",
      demo: true,
      error: true,
      report: { id, status: "DEMO FALLBACK", generatedAt: new Date().toISOString() }
    };
  }
}

export async function downloadReportPdf(id: string): Promise<void> {
  try {
    const res = await apiClient.get(`/reports/${id}/pdf`, {
      responseType: "blob"
    });
    const url = window.URL.createObjectURL(new Blob([res.data], { type: "application/pdf" }));
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `Incident_Report_${id}.pdf`);
    document.body.appendChild(link);
    link.click();
    link.remove();
  } catch (err) {
    console.warn("PDF download fallback opening window:", err);
    window.open(`http://127.0.0.1:5000/api/reports/${id}/pdf`, "_blank");
  }
}
