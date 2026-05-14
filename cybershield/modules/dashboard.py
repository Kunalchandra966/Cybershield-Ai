"""
dashboard.py - Security analytics dashboard
Displays scan history, threat statistics, and activity charts using Plotly.
"""

import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import streamlit as st
from datetime import datetime, timedelta
from utils.db import get_user_stats, get_scan_history, get_recent_activity
from utils.helpers import format_timestamp, get_threat_color


def render_dashboard():
    """Render the main cybersecurity dashboard."""
    user = st.session_state.get("user")
    if not user:
        st.error("Please login to view the dashboard.")
        return

    st.markdown(f'<h2 class="module-title">📊 Security Dashboard</h2>', unsafe_allow_html=True)
    st.markdown("Overview of your scan history, threat analytics, and security activity.")

    # Get data
    stats = get_user_stats(user["id"])
    history = get_scan_history(user["id"], limit=100)
    activity = get_recent_activity(user["id"], limit=10)

    # ── KPI Cards ─────────────────────────────────────────────────────────────
    k1, k2, k3, k4 = st.columns(4)

    total_scans = stats["total_scans"]
    high_threats = stats["by_threat"].get("HIGH", 0) + stats["by_threat"].get("CRITICAL", 0)
    safe_count = stats["by_threat"].get("SAFE", 0) + stats["by_threat"].get("LOW", 0)
    security_score = max(0, 100 - (high_threats * 10) - (stats["avg_threat_score"] * 0.5))

    with k1:
        st.markdown(_kpi_card("🔍 Total Scans", str(total_scans), "#00d4ff"), unsafe_allow_html=True)
    with k2:
        st.markdown(_kpi_card("🚨 High Threats", str(high_threats), "#ef4444"), unsafe_allow_html=True)
    with k3:
        st.markdown(_kpi_card("✅ Safe Results", str(safe_count), "#22c55e"), unsafe_allow_html=True)
    with k4:
        score_color = "#22c55e" if security_score > 75 else "#f59e0b" if security_score > 50 else "#ef4444"
        st.markdown(_kpi_card("🛡️ Security Score", f"{security_score:.0f}/100", score_color), unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    if not history:
        # Empty state with placeholder charts
        st.info("🔍 No scans yet. Start scanning to see your threat analytics here.")
        _render_sample_charts()
        return

    # ── Charts Row ─────────────────────────────────────────────────────────────
    col_left, col_right = st.columns(2)

    with col_left:
        _render_threat_distribution(stats)

    with col_right:
        _render_scan_type_chart(stats)

    # ── Threat Score Over Time ─────────────────────────────────────────────────
    _render_score_timeline(history)

    # ── Scan History Table ────────────────────────────────────────────────────
    st.markdown("#### Recent Scan History")
    df = pd.DataFrame(history)
    if not df.empty:
        df["timestamp"] = df["timestamp"].apply(format_timestamp)
        df["score_bar"] = df["score"].apply(lambda s: f"{s:.0f}/100")
        display_df = df[["scan_type", "target", "threat_level", "score_bar", "timestamp"]].rename(columns={
            "scan_type": "Type",
            "target": "Target",
            "threat_level": "Threat Level",
            "score_bar": "Score",
            "timestamp": "Time",
        })
        st.dataframe(
            display_df.head(20),
            use_container_width=True,
            hide_index=True,
        )

    # ── Activity Log ─────────────────────────────────────────────────────────
    if activity:
        with st.expander("📋 Recent Activity Log"):
            for entry in activity:
                ts = format_timestamp(entry.get("timestamp", ""))
                action = entry.get("action", "")
                details = entry.get("details", "")
                st.markdown(f"- `{ts}` — **{action}** {details}")


def _kpi_card(title: str, value: str, color: str) -> str:
    return f"""
    <div style="background:#0d1117; border:1px solid {color}40; border-top:3px solid {color};
                border-radius:10px; padding:1.2rem; text-align:center; min-height:100px;">
        <div style="font-size:0.8rem; color:#94a3b8; text-transform:uppercase; letter-spacing:0.05em; margin-bottom:0.5rem;">{title}</div>
        <div style="font-size:2rem; font-weight:800; color:{color};">{value}</div>
    </div>
    """


def _render_threat_distribution(stats: dict):
    """Pie chart of threat level distribution."""
    by_threat = stats.get("by_threat", {})
    if not by_threat:
        st.info("No threat data yet.")
        return

    colors_map = {"SAFE": "#22c55e", "LOW": "#84cc16", "MEDIUM": "#f59e0b",
                  "HIGH": "#ef4444", "CRITICAL": "#dc2626"}

    labels = list(by_threat.keys())
    values = list(by_threat.values())
    colors = [colors_map.get(l, "#94a3b8") for l in labels]

    fig = go.Figure(go.Pie(
        labels=labels,
        values=values,
        marker_colors=colors,
        hole=0.5,
        textinfo="label+percent",
        hovertemplate="%{label}: %{value} scans<extra></extra>",
    ))
    fig.update_layout(
        title="Threat Level Distribution",
        paper_bgcolor="#0a0e1a",
        plot_bgcolor="#0a0e1a",
        font=dict(color="#e2e8f0"),
        showlegend=True,
        legend=dict(bgcolor="#0d1117", bordercolor="#1e293b"),
        margin=dict(t=40, b=0, l=0, r=0),
        height=320,
    )
    st.plotly_chart(fig, use_container_width=True)


def _render_scan_type_chart(stats: dict):
    """Bar chart of scans by type."""
    by_type = stats.get("by_type", {})
    if not by_type:
        st.info("No scan type data yet.")
        return

    fig = go.Figure(go.Bar(
        x=list(by_type.values()),
        y=list(by_type.keys()),
        orientation="h",
        marker_color="#00d4ff",
        hovertemplate="%{y}: %{x} scans<extra></extra>",
    ))
    fig.update_layout(
        title="Scans by Type",
        paper_bgcolor="#0a0e1a",
        plot_bgcolor="#0d1117",
        font=dict(color="#e2e8f0"),
        xaxis=dict(gridcolor="#1e293b"),
        yaxis=dict(gridcolor="#1e293b"),
        margin=dict(t=40, b=0, l=0, r=0),
        height=320,
    )
    st.plotly_chart(fig, use_container_width=True)


def _render_score_timeline(history: list):
    """Line chart of threat scores over time."""
    if len(history) < 2:
        return

    df = pd.DataFrame(history)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp")

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=df["timestamp"],
        y=df["score"],
        mode="lines+markers",
        name="Threat Score",
        line=dict(color="#00d4ff", width=2),
        marker=dict(size=6, color=df["score"],
                    colorscale=[[0, "#22c55e"], [0.5, "#f59e0b"], [1, "#dc2626"]]),
        hovertemplate="%{x|%b %d %H:%M}<br>Score: %{y:.0f}<extra></extra>",
    ))
    # Threshold lines
    fig.add_hline(y=60, line_dash="dot", line_color="#f59e0b", opacity=0.5,
                  annotation_text="Medium threshold")
    fig.add_hline(y=80, line_dash="dot", line_color="#ef4444", opacity=0.5,
                  annotation_text="High threshold")

    fig.update_layout(
        title="Threat Score History",
        paper_bgcolor="#0a0e1a",
        plot_bgcolor="#0d1117",
        font=dict(color="#e2e8f0"),
        xaxis=dict(gridcolor="#1e293b"),
        yaxis=dict(gridcolor="#1e293b", range=[0, 105]),
        margin=dict(t=40, b=0, l=0, r=10),
        height=280,
    )
    st.plotly_chart(fig, use_container_width=True)


def _render_sample_charts():
    """Show sample charts for empty state."""
    import numpy as np
    # Sample threat distribution
    col1, col2 = st.columns(2)
    with col1:
        fig = go.Figure(go.Pie(
            labels=["SAFE", "LOW", "MEDIUM", "HIGH"],
            values=[45, 30, 15, 10],
            marker_colors=["#22c55e", "#84cc16", "#f59e0b", "#ef4444"],
            hole=0.5,
        ))
        fig.update_layout(
            title="Sample: Threat Distribution",
            paper_bgcolor="#0a0e1a",
            font=dict(color="#e2e8f0"),
            height=280,
            margin=dict(t=40, b=0, l=0, r=0),
        )
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        rng = np.random.default_rng(42)
        dates = pd.date_range(end=datetime.now(), periods=14, freq="D")
        scores = rng.integers(10, 70, size=14).astype(float)
        fig = go.Figure(go.Scatter(
            x=dates, y=scores,
            mode="lines+markers",
            line=dict(color="#00d4ff"),
        ))
        fig.update_layout(
            title="Sample: Threat Score Timeline",
            paper_bgcolor="#0a0e1a",
            plot_bgcolor="#0d1117",
            font=dict(color="#e2e8f0"),
            xaxis=dict(gridcolor="#1e293b"),
            yaxis=dict(gridcolor="#1e293b"),
            height=280,
            margin=dict(t=40, b=0, l=0, r=0),
        )
        st.plotly_chart(fig, use_container_width=True)
