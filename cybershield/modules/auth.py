"""
CyberShield AI - Authentication Module
Handles login, signup, and session management UI.
"""

import streamlit as st
from utils.db import init_db, create_user, login_user, log_activity


def render_auth_page():
    """Render the login/signup page for unauthenticated users."""
    st.markdown("""
    <div class="auth-hero">
        <div class="glitch-title">CYBERSHIELD AI</div>
        <div class="auth-subtitle">Advanced AI-Powered Cybersecurity Toolkit</div>
        <div class="auth-tagline">🛡️ Protect · Detect · Respond</div>
    </div>
    """, unsafe_allow_html=True)

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        tab_login, tab_signup = st.tabs(["🔐 Login", "📝 Sign Up"])

        with tab_login:
            _render_login()

        with tab_signup:
            _render_signup()


def _render_login():
    """Render login form."""
    st.markdown("<br>", unsafe_allow_html=True)
    with st.form("login_form", clear_on_submit=False):
        st.markdown("### Welcome Back")
        username = st.text_input("Username", placeholder="Enter your username")
        password = st.text_input("Password", type="password", placeholder="Enter your password")
        submitted = st.form_submit_button("🔐 Login", use_container_width=True)

        if submitted:
            if not username or not password:
                st.error("Please fill in all fields.")
            else:
                result = login_user(username, password)
                if result["success"]:
                    st.session_state["authenticated"] = True
                    st.session_state["user"] = result["user"]
                    log_activity(result["user"]["id"], "LOGIN", f"User {username} logged in")
                    st.success("Login successful! Redirecting...")
                    st.rerun()
                else:
                    st.error(result["message"])

    st.markdown("""
    <div style="text-align:center; color:#64748b; margin-top:1rem; font-size:0.85rem;">
        Demo: create an account to get started
    </div>
    """, unsafe_allow_html=True)


def _render_signup():
    """Render signup form."""
    st.markdown("<br>", unsafe_allow_html=True)
    with st.form("signup_form", clear_on_submit=True):
        st.markdown("### Create Account")
        username = st.text_input("Username", placeholder="Choose a username")
        email = st.text_input("Email", placeholder="your@email.com")
        password = st.text_input("Password", type="password", placeholder="Min 8 characters")
        confirm = st.text_input("Confirm Password", type="password", placeholder="Repeat password")
        submitted = st.form_submit_button("🚀 Create Account", use_container_width=True)

        if submitted:
            if not all([username, email, password, confirm]):
                st.error("Please fill in all fields.")
            elif len(username) < 3:
                st.error("Username must be at least 3 characters.")
            elif len(password) < 8:
                st.error("Password must be at least 8 characters.")
            elif password != confirm:
                st.error("Passwords do not match.")
            elif "@" not in email:
                st.error("Please enter a valid email address.")
            else:
                result = create_user(username, email, password)
                if result["success"]:
                    st.success("✅ Account created! Please login.")
                else:
                    st.error(result["message"])


def logout():
    """Clear session state and log the user out."""
    if "user" in st.session_state:
        log_activity(st.session_state["user"]["id"], "LOGOUT", "User logged out")
    for key in ["authenticated", "user", "page"]:
        st.session_state.pop(key, None)
    st.rerun()


def get_current_user() -> dict | None:
    """Return current authenticated user or None."""
    if st.session_state.get("authenticated"):
        return st.session_state.get("user")
    return None
