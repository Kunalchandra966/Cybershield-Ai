"""
email_analyzer.py - Email header analysis module
Parses raw email headers to check SPF, DKIM, and DMARC alignment,
and flags common spoofing and phishing indicators.
"""

import re
import socket
import streamlit as st
from datetime import datetime
from utils.db import add_scan


SAMPLE_HEADER = """Delivered-To: victim@gmail.com
Received: from mail.suspicious-domain.tk (mail.suspicious-domain.tk [185.220.101.45])
        by mx.google.com with ESMTP id abc123
        for <victim@gmail.com>; Mon, 13 May 2024 08:00:00 -0700
From: "PayPal Security" <security@paypa1-alerts.ml>
To: victim@gmail.com
Subject: URGENT: Your account has been suspended
Date: Mon, 13 May 2024 08:00:00 -0700
Message-ID: <1234567890@suspicious-domain.tk>
X-Spam-Status: Yes, score=8.5
Authentication-Results: mx.google.com;
   spf=fail (google.com: domain of paypa1-alerts.ml does not designate 185.220.101.45 as permitted sender)
   dkim=fail header.d=paypa1-alerts.ml
Return-Path: <bounce@suspicious-domain.tk>
"""


def parse_email_headers(raw_headers: str) -> dict:
    """Parse and analyze raw email headers for security indicators."""

    def extract_field(name: str) -> str:
        match = re.search(rf"^{name}:\s*(.+)$", raw_headers, re.IGNORECASE | re.MULTILINE)
        return match.group(1).strip() if match else ""

    sender = extract_field("From")
    to_field = extract_field("To")
    subject = extract_field("Subject")
    date = extract_field("Date")
    return_path = extract_field("Return-Path")
    message_id = extract_field("Message-ID")
    auth_results = extract_field("Authentication-Results")

    # Extract IPs from Received headers
    received_ips = re.findall(r'\[(\d+\.\d+\.\d+\.\d+)\]', raw_headers)
    # Extract sender email
    sender_email_match = re.search(r'<([^>]+@[^>]+)>', sender)
    sender_email = sender_email_match.group(1) if sender_email_match else sender
    sender_domain = sender_email.split("@")[-1] if "@" in sender_email else ""

    # SPF check
    spf_status = "UNKNOWN"
    if "spf=pass" in auth_results.lower():
        spf_status = "PASS"
    elif "spf=fail" in auth_results.lower():
        spf_status = "FAIL"
    elif "spf=softfail" in auth_results.lower():
        spf_status = "SOFTFAIL"
    elif "spf=neutral" in auth_results.lower():
        spf_status = "NEUTRAL"

    # DKIM check
    dkim_status = "UNKNOWN"
    if "dkim=pass" in auth_results.lower():
        dkim_status = "PASS"
    elif "dkim=fail" in auth_results.lower():
        dkim_status = "FAIL"
    elif "dkim=none" in auth_results.lower():
        dkim_status = "NONE"

    # DMARC check
    dmarc_status = "UNKNOWN"
    if "dmarc=pass" in auth_results.lower():
        dmarc_status = "PASS"
    elif "dmarc=fail" in auth_results.lower():
        dmarc_status = "FAIL"

    # Spoofing indicators
    spoofing_flags = []
    if spf_status in ("FAIL", "SOFTFAIL"):
        spoofing_flags.append("🚨 SPF check failed — sender IP not authorized")
    if dkim_status == "FAIL":
        spoofing_flags.append("🚨 DKIM signature invalid — message may be forged")
    if return_path and sender_email:
        rp_domain = re.search(r'@([^>]+)', return_path)
        if rp_domain and rp_domain.group(1).lower() != sender_domain.lower():
            spoofing_flags.append("⚠️ Return-Path domain differs from sender domain")

    # Suspicious keywords in subject
    suspicious_subjects = ["urgent", "suspended", "verify", "account", "click", "password",
                           "winner", "free", "prize", "limited", "confirm", "security alert"]
    subject_flags = [w for w in suspicious_subjects if w in subject.lower()]
    if subject_flags:
        spoofing_flags.append(f"⚠️ Suspicious subject keywords: {', '.join(subject_flags[:4])}")

    # Spam score
    spam_score_match = re.search(r'score=([0-9.]+)', raw_headers, re.IGNORECASE)
    spam_score = float(spam_score_match.group(1)) if spam_score_match else None

    # Risk scoring
    risk_score = 0
    if spf_status == "FAIL": risk_score += 30
    elif spf_status in ("SOFTFAIL", "NEUTRAL"): risk_score += 10
    if dkim_status == "FAIL": risk_score += 25
    if dmarc_status == "FAIL": risk_score += 20
    risk_score += len(spoofing_flags) * 8
    if spam_score and spam_score > 5: risk_score += min(30, int(spam_score) * 3)
    risk_score = min(100, risk_score)

    if risk_score < 15: threat_level = "SAFE"
    elif risk_score < 35: threat_level = "LOW"
    elif risk_score < 60: threat_level = "MEDIUM"
    elif risk_score < 80: threat_level = "HIGH"
    else: threat_level = "CRITICAL"

    # IP geolocation (best effort)
    origin_ip = received_ips[0] if received_ips else "Unknown"

    return {
        "sender": sender,
        "sender_email": sender_email,
        "sender_domain": sender_domain,
        "to": to_field,
        "subject": subject,
        "date": date,
        "return_path": return_path,
        "message_id": message_id,
        "origin_ip": origin_ip,
        "received_ips": received_ips,
        "spf_status": spf_status,
        "dkim_status": dkim_status,
        "dmarc_status": dmarc_status,
        "spam_score": spam_score,
        "spoofing_flags": spoofing_flags,
        "risk_score": risk_score,
        "threat_level": threat_level,
    }


def render_email_analyzer():
    """Render the email header analyzer page."""
    st.markdown('<h2 class="module-title">📧 Email Header Analyzer</h2>', unsafe_allow_html=True)
    st.markdown("Paste raw email headers to detect spoofing, phishing indicators, and authentication failures.")

    col1, col2 = st.columns([4, 1])
    with col2:
        if st.button("📋 Load Example", use_container_width=True):
            st.session_state["email_header_input"] = SAMPLE_HEADER

    raw_headers = st.text_area(
        "Paste raw email headers here",
        value=st.session_state.get("email_header_input", ""),
        height=200,
        placeholder="Paste the full email headers (From:, Received:, Authentication-Results:, etc.)"
    )

    if st.button("🔍 Analyze Headers", use_container_width=True, type="primary") and raw_headers:
        with st.spinner("Analyzing email headers..."):
            result = parse_email_headers(raw_headers)

        score = result["risk_score"]
        level = result["threat_level"]
        color = {"SAFE": "#22c55e", "LOW": "#84cc16", "MEDIUM": "#f59e0b",
                 "HIGH": "#ef4444", "CRITICAL": "#dc2626"}.get(level, "#94a3b8")

        # Result header
        st.markdown(f"""
        <div class="result-card" style="border-color:{color};">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:1rem;">
                <div>
                    <div class="stat-label">Risk Score</div>
                    <div class="big-score" style="color:{color};">{score}/100</div>
                    <div class="threat-badge" style="background:{color}20; color:{color}; border:1px solid {color};">{level}</div>
                </div>
                <div>
                    <div class="stat-label">Sender</div>
                    <div style="font-size:0.95rem; font-weight:600;">{result['sender_email'] or 'Unknown'}</div>
                    <div style="color:#64748b; font-size:0.82rem;">{result['sender_domain']}</div>
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

        st.progress(score / 100)

        # Auth checks
        st.markdown("#### Authentication Results")
        auth_cols = st.columns(3)
        auth_checks = [
            ("SPF", result["spf_status"]),
            ("DKIM", result["dkim_status"]),
            ("DMARC", result["dmarc_status"]),
        ]
        status_colors = {"PASS": "#22c55e", "FAIL": "#ef4444", "SOFTFAIL": "#f59e0b",
                         "NEUTRAL": "#f59e0b", "NONE": "#64748b", "UNKNOWN": "#64748b"}
        for i, (name, status) in enumerate(auth_checks):
            with auth_cols[i]:
                sc = status_colors.get(status, "#94a3b8")
                st.markdown(f"""
                <div style="background:#0d1117; border-radius:8px; padding:1rem; text-align:center;">
                    <div style="font-size:1.3rem; color:{sc};">{'✅' if status == 'PASS' else '❌' if status == 'FAIL' else '⚠️'}</div>
                    <div style="font-weight:700;">{name}</div>
                    <div style="color:{sc}; font-weight:600;">{status}</div>
                </div>
                """, unsafe_allow_html=True)

        # Email metadata
        with st.expander("📋 Email Metadata", expanded=True):
            meta_items = [
                ("From", result["sender"]),
                ("To", result["to"]),
                ("Subject", result["subject"]),
                ("Date", result["date"]),
                ("Return-Path", result["return_path"]),
                ("Origin IP", result["origin_ip"]),
                ("All Received IPs", ", ".join(result["received_ips"]) or "None found"),
                ("Spam Score", str(result["spam_score"]) if result["spam_score"] else "N/A"),
            ]
            for label, value in meta_items:
                if value:
                    st.markdown(f"**{label}:** `{value}`")

        # Spoofing flags
        if result["spoofing_flags"]:
            st.markdown("#### ⚠️ Security Flags")
            for flag in result["spoofing_flags"]:
                st.markdown(f"- {flag}")
        else:
            st.success("✅ No spoofing indicators detected.")

        # Save history
        user = st.session_state.get("user")
        if user:
            add_scan(user["id"], "Email Analysis", result["sender_email"] or "unknown",
                     f"SPF:{result['spf_status']} DKIM:{result['dkim_status']}", level, score)

        st.session_state.pop("email_header_input", None)
