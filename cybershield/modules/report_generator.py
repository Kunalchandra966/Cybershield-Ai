"""
report_generator.py - PDF security report generator
Builds a formatted PDF report from scan history and stats using ReportLab.
"""

import io
import streamlit as st
from datetime import datetime
from utils.db import get_scan_history, get_user_stats
from utils.helpers import format_timestamp


def generate_pdf_report(user: dict, history: list, stats: dict) -> bytes:
    """Generate a professional PDF report using ReportLab."""
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable, KeepTogether
    )
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=0.75*inch,
                             bottomMargin=0.75*inch, leftMargin=inch, rightMargin=inch)

    # Colors
    DARK = colors.HexColor("#0a0e1a")
    CYAN = colors.HexColor("#00d4ff")
    WHITE = colors.white
    GRAY = colors.HexColor("#94a3b8")
    GREEN = colors.HexColor("#22c55e")
    RED = colors.HexColor("#ef4444")
    YELLOW = colors.HexColor("#f59e0b")

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("title", parent=styles["Title"],
                                  fontName="Helvetica-Bold", fontSize=24,
                                  textColor=CYAN, alignment=TA_CENTER, spaceAfter=6)
    subtitle_style = ParagraphStyle("subtitle", parent=styles["Normal"],
                                     fontName="Helvetica", fontSize=11,
                                     textColor=GRAY, alignment=TA_CENTER, spaceAfter=20)
    heading_style = ParagraphStyle("heading", parent=styles["Heading2"],
                                    fontName="Helvetica-Bold", fontSize=13,
                                    textColor=CYAN, spaceBefore=16, spaceAfter=8)
    body_style = ParagraphStyle("body", parent=styles["Normal"],
                                 fontName="Helvetica", fontSize=10,
                                 textColor=colors.black, spaceAfter=6)
    small_style = ParagraphStyle("small", parent=styles["Normal"],
                                  fontName="Helvetica", fontSize=9,
                                  textColor=GRAY)

    # Author details
    AUTHOR_NAME = "Kunal Gautam"
    AUTHOR_COURSE = "Bachelor of Computer Applications (BCA)"
    AUTHOR_UNIVERSITY = "Delhi Skill and Entrepreneurship University"

    story = []

    # Title page header
    story.append(Spacer(1, 0.3*inch))
    story.append(Paragraph("CYBERSHIELD AI", title_style))
    story.append(Paragraph("Cybersecurity Scan Report", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN))
    story.append(Spacer(1, 0.25*inch))

    # Author / project info block
    author_style = ParagraphStyle("author", parent=styles["Normal"],
                                   fontName="Helvetica-Bold", fontSize=11,
                                   textColor=colors.HexColor("#1e293b"),
                                   alignment=TA_CENTER, spaceAfter=4)
    author_sub_style = ParagraphStyle("author_sub", parent=styles["Normal"],
                                       fontName="Helvetica", fontSize=10,
                                       textColor=GRAY, alignment=TA_CENTER, spaceAfter=3)

    story.append(Paragraph("Submitted by", author_sub_style))
    story.append(Paragraph(AUTHOR_NAME, author_style))
    story.append(Paragraph(AUTHOR_COURSE, author_sub_style))
    story.append(Paragraph(AUTHOR_UNIVERSITY, author_sub_style))
    story.append(Spacer(1, 0.1*inch))
    story.append(HRFlowable(width="60%", thickness=1, color=colors.HexColor("#e2e8f0")))
    story.append(Spacer(1, 0.25*inch))

    # Report metadata
    meta_data = [
        ["Report Generated", datetime.now().strftime("%B %d, %Y at %H:%M:%S")],
        ["Total Scans", str(stats.get("total_scans", 0))],
    ]
    meta_table = Table(meta_data, colWidths=[2*inch, 4*inch])
    meta_table.setStyle(TableStyle([
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor("#334155")),
        ('ROWBACKGROUNDS', (0, 0), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 0.3*inch))

    # Security Summary
    story.append(Paragraph("Executive Summary", heading_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
    story.append(Spacer(1, 0.1*inch))

    by_threat = stats.get("by_threat", {})
    high = by_threat.get("HIGH", 0) + by_threat.get("CRITICAL", 0)
    medium = by_threat.get("MEDIUM", 0)
    safe = by_threat.get("SAFE", 0) + by_threat.get("LOW", 0)
    total = stats.get("total_scans", 0)
    security_score = max(0, 100 - (high * 10) - (stats.get("avg_threat_score", 0) * 0.5))

    summary_text = (
        f"During the analyzed period, CyberShield AI performed <b>{total} security scans</b> "
        f"across multiple threat vectors. The analysis identified <b>{high} high or critical risk item(s)</b>, "
        f"<b>{medium} medium risk item(s)</b>, and <b>{safe} safe or low-risk item(s)</b>. "
        f"The overall security score is <b>{security_score:.0f}/100</b>."
    )
    story.append(Paragraph(summary_text, body_style))
    story.append(Spacer(1, 0.2*inch))

    # Threat Breakdown
    threat_data = [["Threat Level", "Count", "Percentage"]]
    for level in ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        count = by_threat.get(level, 0)
        pct = f"{count/total*100:.1f}%" if total > 0 else "0%"
        threat_data.append([level, str(count), pct])

    threat_colors_map = {
        "SAFE": colors.HexColor("#dcfce7"),
        "LOW": colors.HexColor("#f0fdf4"),
        "MEDIUM": colors.HexColor("#fefce8"),
        "HIGH": colors.HexColor("#fef2f2"),
        "CRITICAL": colors.HexColor("#fff1f2"),
    }
    threat_table = Table(threat_data, colWidths=[2*inch, 1.5*inch, 2.5*inch])
    ts_commands = [
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('ALIGN', (1, 0), (-1, -1), 'CENTER'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]
    for i, level in enumerate(["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], 1):
        ts_commands.append(('BACKGROUND', (0, i), (-1, i), threat_colors_map[level]))
    threat_table.setStyle(TableStyle(ts_commands))
    story.append(Paragraph("Threat Level Breakdown", heading_style))
    story.append(threat_table)
    story.append(Spacer(1, 0.3*inch))

    # Scan History
    if history:
        story.append(Paragraph("Recent Scan History", heading_style))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
        story.append(Spacer(1, 0.1*inch))

        scan_data = [["Type", "Target", "Threat", "Score", "Time"]]
        for scan in history[:20]:
            scan_data.append([
                scan.get("scan_type", "")[:20],
                scan.get("target", "")[:30],
                scan.get("threat_level", ""),
                f"{scan.get('score', 0):.0f}",
                format_timestamp(scan.get("timestamp", ""))[:16],
            ])

        scan_table = Table(scan_data, colWidths=[1.2*inch, 2.2*inch, 0.9*inch, 0.6*inch, 1.1*inch])
        scan_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ('TEXTCOLOR', (0, 0), (-1, 0), WHITE),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(scan_table)
        story.append(Spacer(1, 0.3*inch))

    # Recommendations
    story.append(Paragraph("Security Recommendations", heading_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
    story.append(Spacer(1, 0.1*inch))

    recommendations = [
        "Enable Multi-Factor Authentication (MFA) on all critical accounts.",
        "Use a password manager and generate unique passwords for each service.",
        "Keep all operating systems and applications updated with security patches.",
        "Conduct regular phishing awareness training for all team members.",
        "Implement network segmentation to limit the blast radius of breaches.",
        "Maintain encrypted, offline backups following the 3-2-1 backup rule.",
        "Monitor logs and alerts using a SIEM or security monitoring service.",
        "Apply the principle of least privilege across all user accounts.",
        "Conduct regular penetration testing and vulnerability assessments.",
        "Establish and practice an incident response plan.",
    ]
    if high > 0:
        recommendations.insert(0, f"⚠️ URGENT: Review and address the {high} high/critical risk item(s) identified.")

    for i, rec in enumerate(recommendations, 1):
        story.append(Paragraph(f"{i}. {rec}", body_style))

    # Footer
    story.append(Spacer(1, 0.5*inch))
    story.append(HRFlowable(width="100%", thickness=1, color=CYAN))
    story.append(Spacer(1, 0.1*inch))
    story.append(Paragraph(
        f"CyberShield AI | {AUTHOR_NAME} | {AUTHOR_COURSE} | {AUTHOR_UNIVERSITY} | {datetime.now().strftime('%Y')}",
        small_style
    ))

    doc.build(story)
    buffer.seek(0)
    return buffer.read()


def render_report_generator():
    """Render the PDF report generation page."""
    st.markdown('<h2 class="module-title">📄 PDF Report Generator</h2>', unsafe_allow_html=True)
    st.markdown("Generate a professional, downloadable cybersecurity report summarizing your scan history and security posture.")

    user = st.session_state.get("user")
    if not user:
        st.error("Please login to generate reports.")
        return

    stats = get_user_stats(user["id"])
    history = get_scan_history(user["id"])

    # Preview stats
    s1, s2, s3, s4 = st.columns(4)
    with s1:
        st.metric("Total Scans", stats["total_scans"])
    with s2:
        st.metric("High/Critical", stats["by_threat"].get("HIGH", 0) + stats["by_threat"].get("CRITICAL", 0))
    with s3:
        st.metric("Safe/Low", stats["by_threat"].get("SAFE", 0) + stats["by_threat"].get("LOW", 0))
    with s4:
        st.metric("Avg Threat Score", f"{stats['avg_threat_score']:.1f}/100")

    st.markdown("#### Report will include:")
    st.markdown("""
    - 📋 Executive summary with security score
    - 📊 Threat level breakdown table
    - 🕐 Recent scan history (last 20 scans)
    - 🛡️ Top 10 security recommendations
    - ⚠️ Urgent action items (if applicable)
    """)

    if st.button("📄 Generate PDF Report", use_container_width=True, type="primary"):
        if not history:
            st.warning("No scan data found. Run some scans first to generate a meaningful report.")
        else:
            with st.spinner("Generating professional PDF report..."):
                try:
                    pdf_bytes = generate_pdf_report(user, history, stats)
                    filename = f"CyberShield_Report_{user['username']}_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf"
                    st.success("✅ Report generated successfully!")
                    st.download_button(
                        "⬇️ Download PDF Report",
                        data=pdf_bytes,
                        file_name=filename,
                        mime="application/pdf",
                        use_container_width=True,
                    )
                except Exception as e:
                    st.error(f"Failed to generate PDF: {str(e)}")
                    st.info("Tip: Make sure reportlab is installed: `pip install reportlab`")
