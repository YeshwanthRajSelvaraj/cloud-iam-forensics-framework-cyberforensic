"""
Professional forensic PDF report generator.

This module turns existing IAM analysis output into a structured cybersecurity
investigation report suitable for audits and incident response documentation.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Dict, List, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Image,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from config import BASE_DIR, REPORTS_DIR


def _build_styles():
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=28,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=14,
        )
    )
    styles.add(
        ParagraphStyle(
            name="SectionHeader",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#111827"),
            spaceBefore=10,
            spaceAfter=8,
        )
    )
    styles.add(
        ParagraphStyle(
            name="Body",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#1f2937"),
            spaceAfter=5,
        )
    )
    styles.add(
        ParagraphStyle(
            name="BulletBody",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=10,
            leading=13,
            leftIndent=12,
            bulletIndent=4,
            textColor=colors.HexColor("#1f2937"),
            spaceAfter=3,
        )
    )
    styles.add(
        ParagraphStyle(
            name="TinyMuted",
            parent=styles["BodyText"],
            fontName="Helvetica-Oblique",
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#6b7280"),
        )
    )
    return styles


def _header_footer(canvas, doc):
    canvas.saveState()
    width, height = A4

    # Header
    canvas.setFillColor(colors.HexColor("#0f172a"))
    canvas.setFont("Helvetica-Bold", 9)
    canvas.drawString(1.6 * cm, height - 1.1 * cm, "NEXUSSEC | Confidential Cybersecurity Report")
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#6b7280"))
    canvas.drawRightString(width - 1.6 * cm, height - 1.1 * cm, datetime.utcnow().strftime("%Y-%m-%d %H:%M:%SZ"))

    # Footer + page number
    canvas.setFillColor(colors.HexColor("#6b7280"))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(1.6 * cm, 0.8 * cm, "Secure Forensic Investigation of Cloud Access Control and IAM Misconfigurations")
    canvas.drawRightString(width - 1.6 * cm, 0.8 * cm, f"Page {doc.page}")

    # Watermark
    canvas.setFillColorRGB(0.85, 0.85, 0.85, alpha=0.12)
    canvas.setFont("Helvetica-Bold", 42)
    canvas.saveState()
    canvas.translate(width / 2, height / 2)
    canvas.rotate(35)
    canvas.drawCentredString(0, 0, "CONFIDENTIAL")
    canvas.restoreState()
    canvas.restoreState()


def _table(data: List[List[str]], col_widths=None, high_risk_row_indices=None):
    table = Table(data, colWidths=col_widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 1), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if high_risk_row_indices:
        for idx in high_risk_row_indices:
            row_idx = idx + 1  # account for header
            style.extend(
                [
                    ("TEXTCOLOR", (0, row_idx), (-1, row_idx), colors.HexColor("#b91c1c")),
                    ("FONTNAME", (0, row_idx), (-1, row_idx), "Helvetica-Bold"),
                ]
            )
    table.setStyle(TableStyle(style))
    return table


def _find_visual_images() -> List[Tuple[str, str]]:
    """
    Returns list of (title, image_path) for known visual files if present.
    """
    candidates = [
        ("IAM Relationship Graph", os.path.join(BASE_DIR, "static", "iam_graph.png")),
        ("Attack Timeline", os.path.join(BASE_DIR, "outputs", "visualizations", "attack_timeline.png")),
        ("Risk Dashboard", os.path.join(BASE_DIR, "outputs", "visualizations", "risk_dashboard.png")),
        ("Permission Usage", os.path.join(BASE_DIR, "outputs", "visualizations", "permission_usage.png")),
    ]
    return [(title, path) for title, path in candidates if os.path.exists(path)]


def generate_forensic_pdf(
    report: Dict,
    integrity: Dict,
    system_name: str = "NexusSec IAM Forensics Platform",
) -> str:
    """
    Build a professional forensic report PDF from existing analysis output.
    Returns absolute path to generated PDF.
    """
    os.makedirs(REPORTS_DIR, exist_ok=True)
    report_id = report.get("report_id", f"report_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}")
    pdf_path = os.path.join(REPORTS_DIR, f"{report_id}.pdf")

    styles = _build_styles()
    doc = SimpleDocTemplate(
        pdf_path,
        pagesize=A4,
        leftMargin=1.6 * cm,
        rightMargin=1.6 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.4 * cm,
        title="Confidential Cybersecurity Report",
        author="NexusSec",
        subject="Cloud IAM forensic analysis",
    )

    story = []

    # Title page
    story.append(Spacer(1, 2.2 * cm))
    story.append(Paragraph("Secure Forensic Investigation of Cloud Access Control and IAM Misconfigurations", styles["ReportTitle"]))
    story.append(Paragraph("Confidential Cybersecurity Report", styles["SectionHeader"]))
    story.append(Spacer(1, 0.3 * cm))
    story.append(Paragraph(f"<b>System:</b> {system_name}", styles["Body"]))
    story.append(Paragraph(f"<b>Report ID:</b> {report.get('report_id', 'N/A')}", styles["Body"]))
    story.append(Paragraph(f"<b>Generated At:</b> {report.get('generated_at', datetime.utcnow().isoformat() + 'Z')}", styles["Body"]))
    story.append(Paragraph(f"<b>Date:</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%SZ')}", styles["Body"]))
    story.append(Spacer(1, 8.5 * cm))
    story.append(Paragraph("Classification: CONFIDENTIAL | Internal security operations use only", styles["TinyMuted"]))
    story.append(PageBreak())

    risk = report.get("risk_assessment", {})
    timeline = report.get("timeline", []) or []
    suspicious = report.get("suspicious_logins", []) or []
    permission_changes = report.get("permission_changes", []) or []
    violations = report.get("policy_violations", []) or []
    user_risk = report.get("user_risk", {}) or {}

    # Executive Summary
    story.append(Paragraph("Executive Summary", styles["SectionHeader"]))
    summary_text = (
        f"This report summarizes findings from automated IAM forensic analysis. "
        f"Overall risk is assessed as <b>{risk.get('risk_level', 'UNKNOWN')}</b> "
        f"(score: {risk.get('numeric_score', 'N/A')}). "
        f"A total of {len(timeline)} timeline records were included in the report sample, "
        f"with {len(suspicious)} suspicious login indicators and {len(permission_changes)} permission change events."
    )
    story.append(Paragraph(summary_text, styles["Body"]))

    # Incident Overview
    story.append(Paragraph("Incident Overview", styles["SectionHeader"]))
    t_start = timeline[-1]["timestamp"] if timeline else "N/A"
    t_end = timeline[0]["timestamp"] if timeline else "N/A"
    story.append(Paragraph(f"<b>Events analyzed (timeline sample):</b> {len(timeline)}", styles["Body"]))
    story.append(Paragraph(f"<b>Time range:</b> {t_start} to {t_end}", styles["Body"]))
    story.append(Paragraph(f"<b>Evidence integrity status:</b> {integrity.get('status', 'unknown').upper()}", styles["Body"]))

    # Suspicious Activities
    story.append(Paragraph("Suspicious Activities", styles["SectionHeader"]))
    if suspicious:
        activity_table_data = [["Timestamp", "User", "Type", "Source IP", "Details"]]
        for ev in suspicious[:20]:
            activity_table_data.append(
                [
                    str(ev.get("timestamp", "N/A")),
                    str(ev.get("user", "N/A")),
                    str(ev.get("suspicion_type", "N/A")),
                    str(ev.get("source_ip", "N/A")),
                    str(ev.get("details", ""))[:90],
                ]
            )
        story.append(_table(activity_table_data, [3.1 * cm, 2.5 * cm, 2.8 * cm, 2.5 * cm, 7.0 * cm]))
    else:
        story.append(Paragraph("No suspicious login anomalies detected in current dataset.", styles["Body"]))

    # IAM Misconfiguration Analysis
    story.append(Paragraph("IAM Misconfiguration Analysis", styles["SectionHeader"]))
    overprivileged = [v for v in violations if "Admin" in str(v.get("issue", "")) or "Wildcard" in str(v.get("issue", ""))]
    priv_esc = [p for p in permission_changes if p.get("flag") == "PRIVILEGE_ESCALATION"]
    story.append(Paragraph(f"<b>Policy violations:</b> {len(violations)}", styles["Body"]))
    story.append(Paragraph(f"<b>Overprivileged / wildcard indicators:</b> {len(overprivileged)}", styles["Body"]))
    story.append(Paragraph(f"<b>Privilege escalation events:</b> {len(priv_esc)}", styles["Body"]))

    # Permission Timeline
    story.append(Paragraph("Permission Change Timeline", styles["SectionHeader"]))
    if permission_changes:
        p_data = [["Timestamp", "User", "Action", "Policy", "Flag"]]
        for ev in permission_changes[:25]:
            p_data.append(
                [
                    str(ev.get("timestamp", "N/A")),
                    str(ev.get("user", "N/A")),
                    str(ev.get("action", "N/A")),
                    str(ev.get("policy_name", "N/A")),
                    str(ev.get("flag", "OK")),
                ]
            )
        story.append(_table(p_data, [3.2 * cm, 2.3 * cm, 4.2 * cm, 4.4 * cm, 2.5 * cm]))
    else:
        story.append(Paragraph("No IAM permission-change events were identified.", styles["Body"]))

    # User Risk
    story.append(Paragraph("User Risk Profiling", styles["SectionHeader"]))
    if user_risk:
        risk_rows = [["User", "Score", "Risk Level"]]
        high_rows = []
        for idx, (user, info) in enumerate(sorted(user_risk.items(), key=lambda x: x[1].get("score", 0), reverse=True)):
            level = str(info.get("level", "LOW"))
            risk_rows.append([user, str(info.get("score", 0)), level])
            if level == "HIGH":
                high_rows.append(idx)
        story.append(_table(risk_rows, [8.0 * cm, 3.0 * cm, 4.0 * cm], high_rows))
    else:
        story.append(Paragraph("No user risk profile data available.", styles["Body"]))

    story.append(PageBreak())

    # Visual insights
    story.append(Paragraph("Visual Insights", styles["SectionHeader"]))
    visuals = _find_visual_images()
    if visuals:
        for title, path in visuals:
            story.append(Paragraph(title, styles["Body"]))
            img = Image(path)
            img.drawWidth = 16.5 * cm
            img.drawHeight = 7.8 * cm
            story.append(img)
            story.append(Spacer(1, 0.35 * cm))
    else:
        story.append(
            Paragraph(
                "No PNG visualization assets found in outputs. Interactive charts are available on the dashboard.",
                styles["Body"],
            )
        )

    # Key findings and recommendations
    story.append(Paragraph("Key Findings", styles["SectionHeader"]))
    key_findings = [
        f"Overall risk level is {risk.get('risk_level', 'UNKNOWN')} with score {risk.get('numeric_score', 'N/A')}.",
        f"{len(suspicious)} suspicious login events indicate potential brute-force/unusual-time/IP anomalies.",
        f"{len(priv_esc)} explicit privilege escalation indicators were observed in permission operations.",
        f"{len(violations)} policy violations suggest IAM posture hardening opportunities.",
    ]
    for item in key_findings:
        story.append(Paragraph(item, styles["BulletBody"], bulletText="•"))

    story.append(Paragraph("Recommendations", styles["SectionHeader"]))
    recommendations = [
        "Enforce least-privilege IAM roles and remove wildcard permissions.",
        "Enable MFA and strengthen authentication controls for all privileged identities.",
        "Add policy hardening with explicit deny controls for high-risk actions.",
        "Continuously monitor permission changes and investigate privilege-escalation flags quickly.",
    ]
    for item in recommendations:
        story.append(Paragraph(item, styles["BulletBody"], bulletText="•"))

    story.append(Paragraph("Conclusion", styles["SectionHeader"]))
    story.append(
        Paragraph(
            "This investigation report consolidates IAM telemetry, anomaly detection, policy analysis, "
            "and identity risk scoring into an audit-ready forensic artifact suitable for security operations "
            "and compliance review.",
            styles["Body"],
        )
    )

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return pdf_path

