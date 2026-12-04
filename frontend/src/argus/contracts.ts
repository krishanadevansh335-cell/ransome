export type Severity = "LOW" | "GUARDED" | "HIGH" | "CRITICAL";
export type Source = "Filesystem" | "Network" | "Process" | "System";
export type Stage =
  "Open" | "Investigating" | "Awaiting approval" | "In response" | "Resolved";
export interface EvidenceEvent {
  id: string;
  timestamp: string;
  source: Source;
  description: string;
  severity: Severity;
  incident: string | null;
  detail: string;
}
export interface Incident {
  id: string;
  name: string;
  stage: Stage;
  severity: Severity;
  endpoint: string;
  note: string;
}
export interface Snapshot {
  monitoring?: {
    running: boolean;
    directory: string;
    windowProgress: number;
    durationSeconds: number;
    sensorStatus: string;
  };
  investigation?: {
    state:
      "Idle" | "Collecting evidence" | "Analysing" | "Completed" | "Failed";
    finding?: string;
    references: string[];
  };
  endpoint?: string;
  risk?: {
    score: number;
    classification: Severity;
    probability: number;
    filesystem: string;
    system: string;
    honeypot: string;
  };
  events?: EvidenceEvent[];
  incidents?: Incident[];
  connections?: { remote: string; protocol: string; process: string }[];
  counts?: {
    events?: number;
    suspicious?: number;
    endpoints?: number;
    investigations?: number;
  };
  pulse?: Record<Source, number[]>;
  files?: Record<string, number>;
  asOf: string;
}
// Production hosts supply a read-only snapshot. Mutations belong to the existing host services.
export interface SecurityAdapter {
  monitor?: MonitorController;
  exportDetectionPdf?(): Promise<Blob>;
  soar?: {
    listPendingApprovals(): Promise<any>;
    approveAction(actionId: string, approver?: string, comment?: string): Promise<any>;
    rejectAction(actionId: string, approver?: string, comment?: string): Promise<any>;
    executeAction(actionId: string, dryRun?: boolean): Promise<any>;
    verifyIncident(incidentId: string, containmentConfirmed?: boolean): Promise<any>;
    exportIncidentPdf?(incidentId: string): Promise<Blob>;
    chatAboutIncident?(incidentId: string, question: string): Promise<any>;
  };
  read(signal: AbortSignal): Promise<Snapshot>;
  subscribe?(
    update: (value: Snapshot) => void,
    onDisconnect: () => void,
  ): () => void;
}
declare global {
  interface Window {
    argusAdapter?: SecurityAdapter;
  }
}
export interface MonitorController {
  selectDirectory(): Promise<string | null>;
  start(directory: string): Promise<void>;
  stop(): Promise<void>;
}
