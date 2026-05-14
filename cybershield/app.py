"""
app.py - CyberShield AI main entry point
Loads all modules and handles page routing.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import streamlit as st

# page config must be the first Streamlit call
st.set_page_config(
    page_title="CyberShield AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# initialise database tables on startup
from utils.db import init_db
init_db()

# custom CSS - dark hacker theme
st.markdown("""
<style>
/* Fonts */
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@300;400;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Exo 2', sans-serif;
}

/* App background */
.stApp {
    background: linear-gradient(135deg, #060a16 0%, #0a0e1a 50%, #050810 100%);
    min-height: 100vh;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #070b18 0%, #0a0f1e 100%);
    border-right: 1px solid #00d4ff22;
}
[data-testid="stSidebar"] .stSelectbox label,
[data-testid="stSidebar"] p,
[data-testid="stSidebar"] span {
    color: #94a3b8 !important;
}

/* Auth page hero */
.auth-hero {
    text-align: center;
    padding: 2rem 0 1.5rem;
}
.glitch-title {
    font-family: 'Share Tech Mono', monospace;
    font-size: 3.5rem;
    font-weight: 800;
    color: #00d4ff;
    text-shadow: 0 0 20px #00d4ff80, 0 0 40px #00d4ff40;
    letter-spacing: 0.12em;
    animation: glow 2s ease-in-out infinite alternate;
}
@keyframes glow {
    from { text-shadow: 0 0 10px #00d4ff60, 0 0 20px #00d4ff30; }
    to   { text-shadow: 0 0 25px #00d4ff, 0 0 50px #00d4ff80, 0 0 80px #00d4ff40; }
}
.auth-subtitle {
    font-size: 1.15rem;
    color: #64748b;
    margin: 0.5rem 0 0.25rem;
    letter-spacing: 0.05em;
}
.auth-tagline {
    font-family: 'Share Tech Mono', monospace;
    color: #00d4ff;
    font-size: 1rem;
    letter-spacing: 0.1em;
    opacity: 0.8;
}

/* Module page titles */
.module-title {
    font-size: 1.8rem;
    font-weight: 700;
    color: #00d4ff;
    margin-bottom: 0.25rem;
    text-shadow: 0 0 15px #00d4ff40;
}

/* Result cards */
.result-card {
    background: linear-gradient(135deg, #0d1117 0%, #0f172a 100%);
    border: 1px solid #00d4ff44;
    border-left: 4px solid #00d4ff;
    border-radius: 12px;
    padding: 1.5rem;
    margin: 1rem 0;
}

/* Large score display */
.big-score {
    font-size: 3rem;
    font-weight: 800;
    line-height: 1;
    margin: 0.25rem 0;
}

/* Stat label text */
.stat-label {
    font-size: 0.78rem;
    color: #64748b;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    font-weight: 600;
}

/* Threat level badge pill */
.threat-badge {
    display: inline-block;
    padding: 0.25rem 0.9rem;
    border-radius: 999px;
    font-size: 0.8rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    margin-top: 0.4rem;
    font-family: 'Share Tech Mono', monospace;
}

/* Metric cards */
[data-testid="metric-container"] {
    background: #0d1117;
    border: 1px solid #1e293b;
    border-radius: 10px;
    padding: 1rem;
}
[data-testid="metric-container"] label {
    color: #64748b !important;
    font-size: 0.78rem !important;
    text-transform: uppercase;
    letter-spacing: 0.06em;
}
[data-testid="metric-container"] [data-testid="stMetricValue"] {
    color: #e2e8f0 !important;
    font-size: 1.6rem !important;
    font-weight: 700 !important;
}

/* Buttons */
.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #0369a1 0%, #0284c7 100%);
    color: white;
    border: none;
    font-weight: 600;
    letter-spacing: 0.04em;
    transition: all 0.2s ease;
    box-shadow: 0 0 15px #00d4ff30;
}
.stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #0284c7 0%, #00b4d8 100%);
    box-shadow: 0 0 25px #00d4ff50;
    transform: translateY(-1px);
}
.stButton > button {
    background: #0d1117;
    color: #94a3b8;
    border: 1px solid #1e293b;
    font-weight: 500;
    transition: all 0.2s ease;
}
.stButton > button:hover {
    border-color: #00d4ff44;
    color: #e2e8f0;
}

/* Input fields */
.stTextInput > div > div > input,
.stTextArea textarea {
    background: #0d1117 !important;
    border: 1px solid #1e293b !important;
    color: #e2e8f0 !important;
    border-radius: 8px !important;
}
.stTextInput > div > div > input:focus,
.stTextArea textarea:focus {
    border-color: #00d4ff !important;
    box-shadow: 0 0 0 1px #00d4ff40 !important;
}

/* Tabs */
.stTabs [data-baseweb="tab-list"] {
    background: #0d1117;
    border-radius: 10px;
    padding: 0.25rem;
    gap: 0.25rem;
    border: 1px solid #1e293b;
}
.stTabs [data-baseweb="tab"] {
    background: transparent;
    color: #64748b;
    border-radius: 8px;
    font-weight: 600;
    transition: all 0.2s;
}
.stTabs [aria-selected="true"] {
    background: #0369a1 !important;
    color: white !important;
}

/* Expander */
.streamlit-expanderHeader {
    background: #0d1117;
    border: 1px solid #1e293b;
    border-radius: 8px;
    color: #e2e8f0 !important;
}
.streamlit-expanderContent {
    background: #070b18;
    border: 1px solid #1e293b;
    border-top: none;
    border-radius: 0 0 8px 8px;
}

/* Progress bar */
.stProgress > div > div > div > div {
    background: linear-gradient(90deg, #00d4ff, #7c3aed);
}

/* Alerts */
.stAlert {
    border-radius: 8px;
}

/* File uploader */
[data-testid="stFileUploader"] {
    background: #0d1117;
    border: 2px dashed #1e293b;
    border-radius: 10px;
}

/* Sidebar nav items */
.nav-item {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    padding: 0.65rem 1rem;
    border-radius: 8px;
    cursor: pointer;
    transition: all 0.2s ease;
    color: #64748b;
    font-size: 0.95rem;
    font-weight: 500;
    margin: 0.15rem 0;
    border: 1px solid transparent;
    text-decoration: none;
}
.nav-item:hover {
    background: #0d1117;
    color: #e2e8f0;
    border-color: #1e293b;
}
.nav-item.active {
    background: linear-gradient(135deg, #0369a120, #0284c720);
    color: #00d4ff;
    border-color: #00d4ff30;
    text-shadow: 0 0 8px #00d4ff60;
}

/* Custom scrollbar */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: #0a0e1a; }
::-webkit-scrollbar-thumb { background: #1e293b; border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: #334155; }

/* Code blocks */
code, .stCodeBlock {
    background: #0d1117 !important;
    border: 1px solid #1e293b;
    color: #00d4ff !important;
    font-family: 'Share Tech Mono', monospace !important;
}

/* Dataframe */
[data-testid="stDataFrame"] {
    border: 1px solid #1e293b;
    border-radius: 8px;
    overflow: hidden;
}

/* Chat messages */
[data-testid="stChatMessage"] {
    background: #0d1117;
    border: 1px solid #1e293b;
    border-radius: 10px;
    margin: 0.5rem 0;
}
</style>
""", unsafe_allow_html=True)


# Navigation pages
PAGES = [
    ("📊", "Dashboard"),
    ("🎣", "Phishing Detector"),
    ("🔑", "Password Analyzer"),
    ("🦠", "Malware Scanner"),
    ("🌐", "Network Scanner"),
    ("📧", "Email Analyzer"),
    ("📷", "QR Detector"),
    ("🤖", "AI Assistant"),
    ("🎓", "Awareness Center"),
    ("📄", "Report Generator"),
]


def _ensure_guest_user():
    """Create a guest DB record and set session as guest."""
    from utils.db import get_connection
    from datetime import datetime
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = 'guest'")
    row = cur.fetchone()
    if not row:
        cur.execute(
            "INSERT OR IGNORE INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            ("guest", "guest@cybershield.local", "no-auth", datetime.now().isoformat())
        )
        conn.commit()
        cur.execute("SELECT * FROM users WHERE username = 'guest'")
        row = cur.fetchone()
    conn.close()
    st.session_state["user"] = dict(row)
    st.session_state["guest_mode"] = True


def _is_authenticated() -> bool:
    """Return True if user has logged in or chosen guest mode."""
    return (
        st.session_state.get("authenticated") is True
        or st.session_state.get("guest_mode") is True
    )


def render_sidebar():
    """Render the sidebar navigation."""
    with st.sidebar:
        # Logo / Brand
        st.markdown("""
        <div style="text-align:center; padding:1rem 0 1.5rem;">
            <div style="font-family:'Share Tech Mono',monospace; font-size:1.5rem; 
                        color:#00d4ff; text-shadow: 0 0 15px #00d4ff80; font-weight:800;">
                🛡️ CyberShield AI
            </div>
            <div style="color:#334155; font-size:0.75rem; letter-spacing:0.1em; margin-top:0.25rem;">
                SECURITY TOOLKIT v1.0
            </div>
        </div>
        """, unsafe_allow_html=True)

        # User info
        user = st.session_state.get("user")
        is_guest = st.session_state.get("guest_mode", False)
        if user:
            label = "👤 Guest" if is_guest else f"👤 {user['username']}"
            badge_color = "#475569" if is_guest else "#00d4ff"
            st.markdown(f"""
            <div style="background:#0d1117; border:1px solid {badge_color}30;
                        border-radius:8px; padding:0.6rem 0.9rem; margin-bottom:1rem;
                        display:flex; align-items:center; gap:0.5rem;">
                <span style="color:{badge_color}; font-size:0.85rem; font-weight:600;">{label}</span>
                {"<span style='margin-left:auto;font-size:0.7rem;color:#475569;'>guest</span>" if is_guest else ""}
            </div>
            """, unsafe_allow_html=True)

        st.markdown("**Navigation**")

        for icon, name in PAGES:
            if st.button(f"{icon} {name}", key=f"nav_{name}", use_container_width=True):
                st.session_state["page"] = name
                st.rerun()

        st.markdown("<br>", unsafe_allow_html=True)
        st.divider()

        # Logout / Switch account
        from modules.auth import logout
        if is_guest:
            if st.button("🔐 Login / Register", use_container_width=True):
                for key in ["guest_mode", "user", "page"]:
                    st.session_state.pop(key, None)
                st.rerun()
        else:
            if st.button("🚪 Logout", use_container_width=True):
                logout()

        # Security Status
        st.markdown("""
        <div style="font-size:0.75rem; color:#475569; text-align:center; padding:0.5rem;">
            <div style="color:#22c55e;">● SYSTEM ACTIVE</div>
            <div style="margin-top:0.25rem;">ML Engine: Ready</div>
        </div>
        """, unsafe_allow_html=True)


def render_auth_gate():
    """Show login/signup page with a guest option."""
    from modules.auth import render_auth_page
    render_auth_page()

    st.markdown("<br>", unsafe_allow_html=True)
    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        st.markdown("""
        <div style="text-align:center; color:#475569; font-size:0.85rem; margin-bottom:0.5rem;">
            — or —
        </div>
        """, unsafe_allow_html=True)
        if st.button("👤 Continue as Guest", use_container_width=True):
            _ensure_guest_user()
            st.rerun()
        st.markdown("""
        <div style="text-align:center; color:#334155; font-size:0.78rem; margin-top:0.4rem;">
            Guest mode: scans are not saved to your account
        </div>
        """, unsafe_allow_html=True)


def main():
    """Main application controller."""
    # Show auth gate if not logged in
    if not _is_authenticated():
        render_auth_gate()
        return

    render_sidebar()

    page = st.session_state.get("page", "Dashboard")

    if page == "Dashboard":
        from modules.dashboard import render_dashboard
        render_dashboard()

    elif page == "Phishing Detector":
        from modules.phishing_detector import render_phishing_detector
        render_phishing_detector()

    elif page == "Password Analyzer":
        from modules.password_checker import render_password_checker
        render_password_checker()

    elif page == "Malware Scanner":
        from modules.malware_scanner import render_malware_scanner
        render_malware_scanner()

    elif page == "Network Scanner":
        from modules.network_scanner import render_network_scanner
        render_network_scanner()

    elif page == "Email Analyzer":
        from modules.email_analyzer import render_email_analyzer
        render_email_analyzer()

    elif page == "QR Detector":
        from modules.qr_detector import render_qr_detector
        render_qr_detector()

    elif page == "AI Assistant":
        from modules.chatbot import render_chatbot
        render_chatbot()

    elif page == "Awareness Center":
        from modules.awareness import render_awareness_center
        render_awareness_center()

    elif page == "Report Generator":
        from modules.report_generator import render_report_generator
        render_report_generator()


if __name__ == "__main__":
    main()
