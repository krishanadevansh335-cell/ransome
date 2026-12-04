"""
Backend PDF and Incident Report Generation Service.
Generates comprehensive PDF reports and structured JSON summaries for ransomware threat detections.
"""

from __future__ import annotations

import io
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

logger = logging.getLogger(__name__)


def derive_incident_status(data: dict) -> str:
    """
    Derive the high-level overall incident status from multi-layer telemetry & risk decision.
    Separates the high-level incident status from the sub-component ML classifier label.
    """
    if not data:
        return "SYSTEM SECURE"

    classification = str(data.get("classification") or data.get("prediction") or "").upper()
    decision = str(data.get("decision") or data.get("alert", {}).get("decision") or "").upper()
    risk_level = str(data.get("risk_level") or data.get("alert", {}).get("risk_level") or "").upper()
    severity = str(data.get("alert_severity") or data.get("alert", {}).get("severity") or "").upper()
    action = str(data.get("recommended_action") or data.get("alert", {}).get("recommended_action") or "").upper()

    try:
        risk_score = float(data.get("risk_score") or 0.0)
    except (ValueError, TypeError):
        risk_score = 0.0

    if classification == "RANSOMWARE" or decision in ("CONTAIN_AND_ALERT", "RANSOMWARE_DETECTED", "RANSOMWARE_SUSPECTED") or (("RANSOM" in decision or "CONTAIN" in decision) and not decision.startswith("NO_")):
        return "RANSOMWARE DETECTED"

    if (
        risk_level in ("GUARDED", "HIGH", "CRITICAL", "SUSPICIOUS", "ELEVATED", "MEDIUM")
        or severity in ("WARNING", "ALERT", "CRITICAL", "HIGH")
        or action in ("MONITOR", "ESCALATE", "ISOLATE", "INVESTIGATE")
        or risk_score >= 25.0
    ):
        return "SUSPICIOUS ACTIVITY"

    return "SYSTEM SECURE"


def generate_behavioral_summary(features: dict, classification: str = "SAFE", risk_level: str = "LOW") -> str:
    """
    Generate dynamic, factual behavioral summary from Layer-2 telemetry features.
    Does NOT use hardcoded demo text or claim encryption/entropy elevation unless observed.
    """
    if not features:
        return "No anomalous behavioral indicators recorded during this monitoring window."

    files_renamed = int(features.get("files_renamed", 0) or 0)
    files_modified = int(features.get("files_modified", 0) or 0)
    files_created = int(features.get("files_created", 0) or 0)
    files_deleted = int(features.get("files_deleted", 0) or 0)
    renames_per_sec = float(features.get("renames_per_second", 0.0) or 0.0)
    mods_per_sec = float(features.get("modifications_per_second", 0.0) or 0.0)
    unique_files = int(features.get("unique_files_affected", 0) or 0)
    unique_exts = int(features.get("unique_extensions", 0) or 0)
    common_ext = str(features.get("most_common_extension", "") or "")
    common_ext_count = int(features.get("most_common_extension_count", 0) or 0)
    dest_ratio = float(features.get("destructive_activity_ratio", 0.0) or 0.0)
    avg_entropy = float(features.get("average_entropy", 0.0) or 0.0)
    max_entropy = float(features.get("maximum_entropy", 0.0) or 0.0)

    parts = []
    if files_renamed > 0 and files_modified == 0:
        rate_str = f" at approximately {renames_per_sec:.2f} renames per second" if renames_per_sec > 0 else ""
        ext_str = f", affecting {unique_exts} destination extension{'s' if unique_exts != 1 else ''}" if unique_exts > 0 else ""
        if common_ext:
            ext_str += f" (predominantly {common_ext})"
        parts.append(f"High-frequency mass file renaming observed across {unique_files or files_renamed} files{ext_str}{rate_str}.")
    elif files_renamed > 0 and files_modified > 0:
        parts.append(f"Mixed filesystem activity observed: {files_renamed} files renamed ({renames_per_sec:.2f}/sec) and {files_modified} files modified ({mods_per_sec:.2f}/sec) across {unique_files} unique files.")
    elif files_modified > 0:
        parts.append(f"Rapid file modifications observed across {files_modified} files at {mods_per_sec:.2f} modifications per second.")
    elif files_created > 0 or files_deleted > 0:
        parts.append(f"Observed {files_created} file creation events and {files_deleted} deletion events.")
    else:
        parts.append("Normal background filesystem activity within expected thresholds.")

    if dest_ratio > 0:
        parts.append(f"Destructive activity ratio measured at {dest_ratio:.2f}.")

    if max_entropy >= 7.0:
        parts.append(f"Elevated file entropy detected (max: {max_entropy:.2f}, avg: {avg_entropy:.2f}).")
    elif max_entropy > 0:
        parts.append(f"File entropy remained within normal ranges (max: {max_entropy:.2f}, avg: {avg_entropy:.2f}).")

    if classification == "RANSOMWARE":
        parts.append("Behavioral pattern matches known ransomware signature.")
    elif risk_level in ("GUARDED", "HIGH", "CRITICAL", "WARNING"):
        parts.append("Telemetry indicates anomalous pattern requiring continued monitoring.")
    else:
        parts.append("No containment action required based on verified baseline.")

    return " ".join(parts)


class ReportGeneratorService:
    """Service to compile report structures and generate publication-ready PDF summaries."""

    def build_report_data(self, prediction_row: dict, logs: list = None) -> dict:
        """Construct structured report JSON payload from database prediction and logs."""
        pred_id = prediction_row.get("id") or prediction_row.get("prediction_id") or "001"
        classification = prediction_row.get("classification") or prediction_row.get("prediction") or "SAFE"
        confidence = float(prediction_row.get("confidence", 50.0))
        model_name = prediction_row.get("model_name") or prediction_row.get("model") or "RandomForestClassifier"
        model_version = prediction_row.get("model_version") or prediction_row.get("version") or "1.0.0"
        is_demo = (
            "demo" in str(model_name).lower()
            or "demo" in str(model_version).lower()
            or prediction_row.get("source") == "demo"
            or bool(prediction_row.get("demo"))
        )

        evidence = prediction_row.get("evidence_json") or prediction_row.get("evidence")
        if isinstance(evidence, str):
            try:
                evidence = json.loads(evidence)
            except Exception:
                evidence = {}
        elif not isinstance(evidence, dict):
            evidence = {}

        pred_section = evidence.get("prediction", {})
        risk_section = evidence.get("risk_decision", {})
        alert_section = evidence.get("alert", {})
        layer2_section = evidence.get("layer2", {})
        extra_section = evidence.get("extra", {})
        features = layer2_section.get("features", {})

        # Precise risk score calculation
        raw_risk = (
            prediction_row.get("risk_score")
            or risk_section.get("risk_score")
            or evidence.get("risk_score")
            or 0.0
        )
        try:
            risk_score = round(float(raw_risk), 2)
        except (ValueError, TypeError):
            risk_score = 0.0

        risk_level = (
            prediction_row.get("risk_level")
            or risk_section.get("risk_level")
            or alert_section.get("risk_level")
            or ("CRITICAL" if risk_score >= 75 else "HIGH" if risk_score >= 50 else "GUARDED" if risk_score >= 25 else "LOW")
        )

        decision = (
            prediction_row.get("decision")
            or risk_section.get("decision")
            or alert_section.get("decision")
            or ("CONTAIN_AND_ALERT" if classification == "RANSOMWARE" else "NO_RANSOMWARE_DECISION")
        )

        alert_severity = (
            prediction_row.get("alert_severity")
            or prediction_row.get("severity")
            or alert_section.get("severity")
            or ("CRITICAL" if classification == "RANSOMWARE" else "WARNING" if risk_level in ("GUARDED", "HIGH") else "INFO")
        )

        prob_raw = (
            prediction_row.get("ransomware_probability")
            or pred_section.get("ransomware_probability")
            or pred_section.get("probability")
        )
        try:
            prob_float = float(prob_raw) if prob_raw is not None else (0.95 if classification == "RANSOMWARE" else 0.05)
        except (ValueError, TypeError):
            prob_float = 0.0

        timestamp_val = prediction_row.get("timestamp") or prediction_row.get("detection_time") or prediction_row.get("when")
        if isinstance(timestamp_val, datetime):
            formatted_time = timestamp_val.strftime("%Y-%m-%d %H:%M:%S UTC")
        elif timestamp_val:
            ts_str = str(timestamp_val).replace("T", " ")
            formatted_time = ts_str[:19] + " UTC" if len(ts_str) >= 19 else ts_str
        else:
            formatted_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        logs_list = logs or prediction_row.get("timeline") or []
        affected_directory = (
            prediction_row.get("directory")
            or extra_section.get("monitored_directory")
            or layer2_section.get("monitored_directory")
            or prediction_row.get("affected_path")
            or (os.path.dirname(logs_list[0].get("file_path")) if logs_list and logs_list[0].get("file_path") else None)
            or (os.path.dirname(prediction_row.get("file_path")) if prediction_row.get("file_path") else None)
            or "Unavailable"
        )

        event_count = (
            extra_section.get("window_event_count")
            or layer2_section.get("events_observed")
            or layer2_section.get("total_events")
            or (len(logs_list) if logs_list else 0)
            or prediction_row.get("event_count")
            or 0
        )

        report_summary = generate_behavioral_summary(features, classification, risk_level)

        normalized_report = {
            "id": f"RG-{pred_id}",
            "raw_id": str(pred_id),
            "title": f"Security Incident Report: {pred_id}",
            "when": formatted_time,
            "timestamp": formatted_time,
            "detection_time": formatted_time,
            "incident_status": derive_incident_status({
                "classification": classification,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "decision": decision,
                "alert_severity": alert_severity,
                "alert": alert_section,
            }),
            "prediction": classification,
            "classification": classification,
            "confidence": round(confidence, 1),
            "ransomware_probability": prob_float,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "decision": decision,
            "alert_severity": alert_severity,
            "recommended_action": prediction_row.get("recommended_action") or alert_section.get("recommended_action") or "MONITOR",
            "model_name": model_name,
            "model_version": model_version,
            "threshold": pred_section.get("threshold", 0.69),
            "demo": is_demo,
            "source": "demo" if is_demo else "live",
            "directory": affected_directory,
            "event_count": int(event_count),
            "features": features,
            "evidence": {
                "summary": report_summary,
                "layer2": layer2_section,
                "prediction": pred_section,
                "risk_decision": risk_section,
                "alert": alert_section,
            },
            "timeline": logs_list,
        }
        return normalized_report

    def generate_pdf(self, report_data: dict) -> bytes:
        """Generate PDF byte stream using ReportLab."""
        if not REPORTLAB_AVAILABLE:
            raise RuntimeError("ReportLab library is not installed.")

        # Ensure complete normalized structure
        norm = self.build_report_data(report_data, logs=report_data.get("timeline"))

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36,
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            'DocTitle',
            parent=styles['Heading1'],
            fontSize=16,
            leading=20,
            textColor=colors.HexColor('#0f172a'),
            spaceAfter=4,
        )
        subtitle_style = ParagraphStyle(
            'DocSubtitle',
            parent=styles['Normal'],
            fontSize=9,
            textColor=colors.HexColor('#64748b'),
            spaceAfter=8,
        )
        section_style = ParagraphStyle(
            'SectionHeader',
            parent=styles['Heading2'],
            fontSize=11,
            leading=15,
            textColor=colors.HexColor('#1e293b'),
            spaceBefore=8,
            spaceAfter=4,
        )
        body_style = ParagraphStyle(
            'Body',
            parent=styles['Normal'],
            fontSize=8.5,
            leading=12,
            textColor=colors.HexColor('#334155'),
        )
        table_label_style = ParagraphStyle(
            'TableLabel',
            parent=styles['Normal'],
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#475569'),
        )
        table_val_style = ParagraphStyle(
            'TableVal',
            parent=styles['Normal'],
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#0f172a'),
        )

        elements = []

        # 1. Header & Title
        elements.append(Paragraph("AI RANSOMWARE EARLY DETECTION SYSTEM", subtitle_style))
        report_display_id = norm.get('raw_id') or str(norm.get('id', '101')).replace('RG-', '')
        elements.append(Paragraph(f"Security Incident Report: {report_display_id}", title_style))
        if norm.get("demo"):
            elements.append(Paragraph("<b>[DEMO MODE RECORD · DEMO-1.0]</b>", ParagraphStyle('DemoTag', parent=body_style, textColor=colors.HexColor('#2563eb'))))
        elements.append(Spacer(1, 4))
        elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#cbd5e1'), spaceAfter=8))

        # Status badge colors
        status = norm.get("incident_status", "SUSPICIOUS ACTIVITY")
        status_color = "#dc2626" if status == "RANSOMWARE DETECTED" else "#d97706" if status == "SUSPICIOUS ACTIVITY" else "#16a34a"

        classification = norm.get("classification", "SAFE")
        cls_color = "#dc2626" if classification == "RANSOMWARE" else "#16a34a"

        prob_val = norm.get("ransomware_probability", 0.0)
        prob_pct = f"{prob_val * 100:.1f}%" if prob_val <= 1.0 else f"{prob_val:.1f}%"

        conf_val = norm.get("confidence", 0.0)
        conf_pct = f"{conf_val:.1f}%" if conf_val > 1.0 else f"{conf_val * 100:.1f}%"

        risk_val = norm.get("risk_score", 0.0)
        risk_str = f"{risk_val:.1f}" if isinstance(risk_val, float) and (risk_val * 10) % 10 != 0 else f"{int(risk_val)}"

        # 2. Key Facts Table
        facts_data = [
            [
                Paragraph("<b>Incident Status:</b>", table_label_style),
                Paragraph(f"<font color='{status_color}'><b>{status}</b></font>", table_val_style),
                Paragraph("<b>ML Classification:</b>", table_label_style),
                Paragraph(f"<font color='{cls_color}'><b>{classification}</b></font>", table_val_style),
            ],
            [
                Paragraph("<b>Ransomware Probability:</b>", table_label_style),
                Paragraph(f"<b>{prob_pct}</b>", table_val_style),
                Paragraph("<b>Confidence Score:</b>", table_label_style),
                Paragraph(f"<b>{conf_pct}</b>", table_val_style),
            ],
            [
                Paragraph("<b>Risk Level:</b>", table_label_style),
                Paragraph(f"<b>{norm.get('risk_level')} ({risk_str}/100)</b>", table_val_style),
                Paragraph("<b>Decision:</b>", table_label_style),
                Paragraph(f"<b>{norm.get('decision')}</b>", table_val_style),
            ],
            [
                Paragraph("<b>Alert Severity:</b>", table_label_style),
                Paragraph(f"<b>{norm.get('alert_severity')}</b>", table_val_style),
                Paragraph("<b>Detection Time:</b>", table_label_style),
                Paragraph(f"{norm.get('detection_time')}", table_val_style),
            ],
            [
                Paragraph("<b>Model Name:</b>", table_label_style),
                Paragraph(f"{norm.get('model_name')}", table_val_style),
                Paragraph("<b>Model Version:</b>", table_label_style),
                Paragraph(f"{norm.get('model_version')} (Threshold: {norm.get('threshold', 0.69)})", table_val_style),
            ],
            [
                Paragraph("<b>Affected Directory:</b>", table_label_style),
                Paragraph(f"{norm.get('directory')}", table_val_style),
                Paragraph("<b>Observed Events:</b>", table_label_style),
                Paragraph(f"<b>{norm.get('event_count')}</b>", table_val_style),
            ],
        ]
        t = Table(facts_data, colWidths=[120, 150, 110, 160])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
            ('PADDING', (0, 0), (-1, -1), 4.5),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 10))

        # 3. Behavioral Telemetry Evidence & Dynamic Summary
        elements.append(Paragraph("Behavioral Telemetry Evidence", section_style))
        ev_summary = norm.get("evidence", {}).get("summary", "")
        elements.append(Paragraph(f"<b>Summary:</b> {ev_summary}", body_style))
        elements.append(Spacer(1, 6))

        # Behavioral Features Breakdown Table
        feats = norm.get("features", {})
        if feats:
            feat_rows = [
                [
                    Paragraph("<b>Files Renamed:</b>", table_label_style),
                    Paragraph(f"{feats.get('files_renamed', 0)}", table_val_style),
                    Paragraph("<b>Renames / sec:</b>", table_label_style),
                    Paragraph(f"{float(feats.get('renames_per_second', 0.0)):.2f}", table_val_style),
                    Paragraph("<b>Destructive Ratio:</b>", table_label_style),
                    Paragraph(f"{float(feats.get('destructive_activity_ratio', 0.0)):.2f}", table_val_style),
                ],
                [
                    Paragraph("<b>Files Modified:</b>", table_label_style),
                    Paragraph(f"{feats.get('files_modified', 0)}", table_val_style),
                    Paragraph("<b>Unique Files:</b>", table_label_style),
                    Paragraph(f"{feats.get('unique_files_affected', 0)}", table_val_style),
                    Paragraph("<b>Average Entropy:</b>", table_label_style),
                    Paragraph(f"{float(feats.get('average_entropy', 0.0)):.2f}", table_val_style),
                ],
                [
                    Paragraph("<b>Files Created:</b>", table_label_style),
                    Paragraph(f"{feats.get('files_created', 0)}", table_val_style),
                    Paragraph("<b>Unique Extensions:</b>", table_label_style),
                    Paragraph(f"{feats.get('unique_extensions', 0)}", table_val_style),
                    Paragraph("<b>Maximum Entropy:</b>", table_label_style),
                    Paragraph(f"{float(feats.get('maximum_entropy', 0.0)):.2f}", table_val_style),
                ],
            ]
            ft = Table(feat_rows, colWidths=[90, 80, 90, 80, 100, 100])
            ft.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f1f5f9')),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
                ('PADDING', (0, 0), (-1, -1), 3.5),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            elements.append(ft)
            elements.append(Spacer(1, 10))

        # 4. Event Observation Timeline Table
        elements.append(Paragraph("Event Observation Timeline", section_style))
        timeline_rows = [["Time", "Event Type", "Target File / Path", "Risk / Status"]]
        raw_timeline = norm.get("timeline", [])

        for item in raw_timeline[:20]:
            event_type = str(item.get("event_type") or item.get("type") or "RENAMED").upper()
            src = item.get("source_path") or item.get("src_path")
            dst = item.get("destination_path") or item.get("dest_path")
            src_name = str(src).split(os.sep)[-1].split("/")[-1] if src else None
            dst_name = str(dst).split(os.sep)[-1].split("/")[-1] if dst else None

            if event_type == "RENAMED" and src_name and dst_name:
                target_str = f"{src_name} → {dst_name}"
            else:
                target_str = str(item.get("file_name") or item.get("file") or dst_name or src_name or item.get("path") or item.get("file_path") or "—")

            time_str = str(item.get("time") or item.get("timestamp") or "—")
            if "T" in time_str:
                time_str = time_str.split("T")[-1][:12]

            risk_display = str(item.get("status") or item.get("risk") or item.get("risk_score") or "Observed")

            timeline_rows.append([
                time_str,
                event_type,
                target_str,
                risk_display,
            ])

        if len(timeline_rows) == 1:
            timeline_rows.append(["—", "NO EVENTS", "No individual filesystem events logged for this window", "Observed"])

        tt = Table(timeline_rows, colWidths=[80, 75, 305, 80])
        tt.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 7.5),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('PADDING', (0, 0), (-1, -1), 3.5),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')]),
        ]))
        elements.append(tt)
        elements.append(Spacer(1, 10))

        # Footer
        elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor('#cbd5e1'), spaceAfter=6))
        elements.append(Paragraph("Automated Incident Report generated by AI Ransomware Detection System. Confidential.", subtitle_style))

        doc.build(elements)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes


report_generator = ReportGeneratorService()


def generate_post_incident_report(incident: Dict[str, Any]) -> Dict[str, Any]:
    """
    Stage 8: Generate a complete, structured post-incident report from a Stage 6
    incident ticket without mutating raw Stage 2 evidence.
    """
    inv = incident.get("investigation_summary") or {}
    ev = incident.get("evidence_ref") or {}
    rb = incident.get("runbook_execution") or {}
    ver = incident.get("verification_result") or {}
    triage = incident.get("triage") or {}
    rulebook = incident.get("rulebook") or {}

    if not triage and inv:
        try:
            from backend.triage_engine import classify_ransomware_type
            from backend.rulebook_engine import get_rulebook_for_type
        except ImportError:
            from triage_engine import classify_ransomware_type
            from rulebook_engine import get_rulebook_for_type
        triage = classify_ransomware_type(evidence_bundle=ev)
        rulebook = get_rulebook_for_type(triage["ransomware_type"])

    return {
        "stage": "post_incident_report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "incident_id": incident.get("incident_id"),
        "executive_summary": inv.get("attack_chain_summary") or "Incident lifecycle completed.",
        "threat_classification": triage,
        "response_rulebook": rulebook,
        "attack_timeline": [
            {"event": "incident_created", "timestamp": incident.get("created_at")},
            {"event": "evidence_collected", "timestamp": ev.get("collected_at")},
            {"event": "investigation_completed", "timestamp": inv.get("investigated_at")},
            {"event": "runbook_selected", "timestamp": rb.get("selected_at")},
            {"event": "resolution_verified", "timestamp": ver.get("verified_at")},
        ],
        "root_cause": inv.get("attack_chain_summary"),
        "affected_endpoints": incident.get("affected_endpoints") or [],
        "evidence": ev,
        "investigation_findings": inv,
        "containment_actions": incident.get("response_actions") or [],
        "approval_history": incident.get("approval_history") or [],
        "resolution_verification": ver,
        "preventive_recommendations": inv.get("recommended_containment") or [],
    }


def render_incident_pdf(incident: Dict[str, Any]) -> bytes:
    """
    Render a Stage 8 post-incident report as a PDF document using ReportLab.
    Includes incident ID and the Stage 2 SHA-256 integrity hash.
    """
    from io import BytesIO
    from xml.sax.saxutils import escape
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    report = generate_post_incident_report(incident)
    ev = report.get("evidence") or {}
    sha256_hash = str(ev.get("sha256_integrity_hash") or "NOT_AVAILABLE")
    triage = report.get("threat_classification") or {}
    ver = report.get("resolution_verification") or {}

    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, title=f"ARGUS Incident Report - {report.get('incident_id')}")
    styles = getSampleStyleSheet()
    story = [
        Paragraph(f"<b>ARGUS Post-Incident Report</b>", styles["Title"]),
        Spacer(1, 10),
        Paragraph(f"<b>Incident ID:</b> {escape(str(report.get('incident_id') or 'UNKNOWN'))}", styles["Normal"]),
        Paragraph(f"<b>Generated At:</b> {escape(str(report.get('generated_at') or ''))}", styles["Normal"]),
        Paragraph(f"<b>Evidence SHA-256 Integrity Hash:</b> {escape(sha256_hash)}", styles["Normal"]),
        Paragraph(
            f"<b>Threat Classification:</b> {escape(str(triage.get('ransomware_type') or 'UNKNOWN'))} "
            f"(confidence={escape(str(triage.get('confidence') or 0.0))})",
            styles["Normal"],
        ),
        Paragraph(
            f"<b>Resolution Status:</b> {escape(str(ver.get('verification_status') or incident.get('status') or 'OPEN'))}",
            styles["Normal"],
        ),
        Spacer(1, 10),
        Paragraph("<b>Executive Summary</b>", styles["Heading2"]),
        Paragraph(escape(str(report.get("executive_summary") or "")), styles["Normal"]),
        Spacer(1, 8),
        Paragraph("<b>Affected Endpoints</b>", styles["Heading2"]),
        Paragraph(escape(", ".join(str(e) for e in (report.get("affected_endpoints") or [])) or "None recorded"), styles["Normal"]),
    ]
    doc.build(story)
    return buf.getvalue()
