// Instrument Panel Editorial: behavior first, state-led color, connected surface, calm under pressure.
export const baseEvents = [
  { time: "10:42:31.201", type: "MODIFY", file: "invoice.docx", path: "C:\\Users\\Demo\\Documents\\invoice.docx", risk: "safe" },
  { time: "10:42:32.084", type: "CREATE", file: "~tmp_4421.tmp", path: "C:\\Users\\Demo\\AppData\\Local\\Temp\\~tmp_4421.tmp", risk: "safe" },
  { time: "10:42:33.390", type: "MODIFY", file: "report.docx", path: "C:\\Users\\Demo\\Documents\\report.docx", risk: "safe" },
  { time: "10:42:34.118", type: "RENAME", file: "backup.zip", path: "C:\\Users\\Demo\\Desktop\\backup.zip", risk: "suspicious" },
  { time: "10:42:35.821", type: "MODIFY", file: "photo.jpg", path: "C:\\Users\\Demo\\Pictures\\photo.jpg", risk: "safe" },
  { time: "10:42:36.094", type: "RENAME", file: "archive.locked", path: "C:\\Users\\Demo\\Projects\\archive.locked", risk: "suspicious" },
  { time: "10:42:37.512", type: "MODIFY", file: "ledger.xlsx", path: "C:\\Users\\Demo\\Documents\\ledger.xlsx", risk: "threat" },
];
export const locations = [
  { name: "Documents", value: 78, label: "High activity", state: "suspicious" },
  { name: "Downloads", value: 31, label: "Low activity", state: "safe" },
  { name: "Desktop", value: 44, label: "Normal activity", state: "safe" },
  { name: "Projects", value: 62, label: "Elevated activity", state: "suspicious" },
];
export const behaviorMetrics = [
  { label: "File writes", value: 78 }, { label: "File renames", value: 61 }, { label: "File creation", value: 42 }, { label: "Entropy change", value: 72 }, { label: "Process activity", value: 31 },
];
export const historyIncidents = [
  { id: "0042", title: "Ransomware behavior detected", when: "Today · 10:42 AM", tone: "threat", count: 12, confidence: "99.2%", directory: "C:\\Users\\Demo\\Documents" },
  { id: "0041", title: "Suspicious rename burst", when: "Yesterday · 16:08 PM", tone: "suspicious", count: 8, confidence: "87.4%", directory: "C:\\Users\\Demo\\Projects" },
  { id: "0040", title: "High entropy variance", when: "Aug 11 · 09:22 AM", tone: "info", count: 5, confidence: "74.1%", directory: "C:\\Users\\Demo\\Downloads" },
];
export const modelRows = [
  { model: "Random Forest", accuracy: "94.2%", precision: "92.8%", recall: "91.6%", f1: "92.2%", roc: "96.1%" },
  { model: "XGBoost", accuracy: "98.7%", precision: "98.1%", recall: "97.9%", f1: "98.0%", roc: "99.3%", active: true },
  { model: "SVM", accuracy: "91.8%", precision: "90.4%", recall: "89.7%", f1: "90.0%", roc: "94.8%" },
];
export const demoPhases = [
  { label: "Normal behavior", risk: 12, confidence: "98.7%", stage: 0 }, { label: "Increasing file activity", risk: 24, confidence: "96.8%", stage: 1 }, { label: "Rapid modifications", risk: 41, confidence: "91.3%", stage: 1 }, { label: "Rapid renaming", risk: 67, confidence: "88.6%", stage: 2 }, { label: "Abnormal entropy", risk: 84, confidence: "95.4%", stage: 3 }, { label: "RANSOMWARE BEHAVIOR DETECTED", risk: 94, confidence: "99.2%", stage: 4 },
];

