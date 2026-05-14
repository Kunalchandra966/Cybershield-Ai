"""
password_checker.py - Password strength analyzer
Calculates Shannon entropy, estimates crack time, scores password strength,
and includes a secure random password generator.
"""

import math
import random
import string
import re
import streamlit as st
from config import COMMON_PASSWORDS_SAMPLE
from utils.helpers import calculate_entropy
from utils.db import add_scan


def calculate_password_strength(password: str) -> dict:
    """
    Comprehensive password analysis.
    Returns strength score, entropy, crack time, and improvement tips.
    """
    if not password:
        return {"error": "No password provided."}

    length = len(password)

    # Character set detection
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>/?`~]', password))

    # Charset size
    charset_size = 0
    if has_lower:   charset_size += 26
    if has_upper:   charset_size += 26
    if has_digit:   charset_size += 10
    if has_special: charset_size += 32

    # Shannon entropy
    entropy = calculate_entropy(password)
    # Combination entropy (more conservative)
    combo_entropy = length * math.log2(charset_size) if charset_size > 0 else 0

    # Crack time estimation (assuming 10^9 hashes/sec for modern GPU)
    GUESSES_PER_SEC = 1_000_000_000  # 1 billion/sec
    if charset_size > 0:
        combinations = charset_size ** length
        seconds = combinations / GUESSES_PER_SEC
    else:
        seconds = 0

    crack_time_str = _format_crack_time(seconds)

    # Pattern detections
    patterns_found = []
    if re.search(r'(.)\1{2,}', password):
        patterns_found.append("Repeated characters")
    if re.search(r'(?:abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)', password.lower()):
        patterns_found.append("Sequential letters")
    if re.search(r'(?:123|234|345|456|567|678|789|890|012)', password):
        patterns_found.append("Sequential numbers")
    if re.search(r'(?:qwerty|asdf|zxcv)', password.lower()):
        patterns_found.append("Keyboard walk")
    if re.search(r'\b(19|20)\d{2}\b', password):
        patterns_found.append("Year detected")

    # Common password check
    is_common = password.lower() in COMMON_PASSWORDS_SAMPLE

    # Scoring
    score = 0
    if length >= 8:   score += 10
    if length >= 12:  score += 15
    if length >= 16:  score += 15
    if has_lower:     score += 10
    if has_upper:     score += 10
    if has_digit:     score += 10
    if has_special:   score += 15
    if entropy > 3.5: score += 10
    if entropy > 4.0: score += 5
    score -= len(patterns_found) * 8
    if is_common:     score -= 40
    score = max(0, min(100, score))

    if score < 25:
        strength = "VERY WEAK"
        color = "#dc2626"
    elif score < 45:
        strength = "WEAK"
        color = "#ef4444"
    elif score < 60:
        strength = "FAIR"
        color = "#f59e0b"
    elif score < 80:
        strength = "STRONG"
        color = "#84cc16"
    else:
        strength = "VERY STRONG"
        color = "#22c55e"

    tips = []
    if length < 12:
        tips.append("Use at least 12 characters.")
    if not has_upper:
        tips.append("Add uppercase letters (A-Z).")
    if not has_lower:
        tips.append("Add lowercase letters (a-z).")
    if not has_digit:
        tips.append("Include numbers (0-9).")
    if not has_special:
        tips.append("Add special characters (!@#$%...).")
    if patterns_found:
        tips.append(f"Avoid predictable patterns: {', '.join(patterns_found)}.")
    if is_common:
        tips.append("This is a commonly used password — change it immediately!")
    if not tips:
        tips.append("Excellent password! Store it securely in a password manager.")

    return {
        "password": "•" * length,
        "length": length,
        "strength": strength,
        "score": score,
        "color": color,
        "entropy": round(entropy, 3),
        "combo_entropy": round(combo_entropy, 1),
        "crack_time": crack_time_str,
        "charset_size": charset_size,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_special": has_special,
        "patterns_found": patterns_found,
        "is_common": is_common,
        "tips": tips,
    }


def _format_crack_time(seconds: float) -> str:
    """Convert seconds to human-readable crack time."""
    if seconds < 1:
        return "Instantly"
    elif seconds < 60:
        return f"{seconds:.0f} seconds"
    elif seconds < 3600:
        return f"{seconds / 60:.0f} minutes"
    elif seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    elif seconds < 2_592_000:
        return f"{seconds / 86400:.1f} days"
    elif seconds < 31_536_000:
        return f"{seconds / 2_592_000:.1f} months"
    elif seconds < 31_536_000_000:
        return f"{seconds / 31_536_000:.1f} years"
    elif seconds < 31_536_000_000_000:
        return f"{seconds / 31_536_000_000:.1f} thousand years"
    else:
        return "Millions of years"


def generate_password(length: int = 16, use_upper: bool = True, use_digits: bool = True,
                      use_special: bool = True) -> str:
    """Generate a cryptographically secure random password."""
    import secrets
    chars = string.ascii_lowercase
    required = [secrets.choice(string.ascii_lowercase)]
    if use_upper:
        chars += string.ascii_uppercase
        required.append(secrets.choice(string.ascii_uppercase))
    if use_digits:
        chars += string.digits
        required.append(secrets.choice(string.digits))
    if use_special:
        special = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        chars += special
        required.append(secrets.choice(special))

    remaining = length - len(required)
    password_list = required + [secrets.choice(chars) for _ in range(remaining)]
    secrets.SystemRandom().shuffle(password_list)
    return "".join(password_list)


def render_password_checker():
    """Render the password security analyzer page."""
    st.markdown('<h2 class="module-title">🔑 Password Security Analyzer</h2>', unsafe_allow_html=True)
    st.markdown("Analyze password strength, entropy, and estimated crack time — or generate a secure password.")

    tab1, tab2 = st.tabs(["🔍 Analyze Password", "🔐 Generate Password"])

    with tab1:
        password = st.text_input(
            "Enter password to analyze",
            type="password",
            placeholder="Type any password to analyze...",
            help="Your password is analyzed locally and never stored."
        )

        show_pass = st.checkbox("Show password in plain text")
        if show_pass and password:
            st.code(password)

        if password:
            result = calculate_password_strength(password)

            if "error" in result:
                st.error(result["error"])
                return

            score = result["score"]
            color = result["color"]
            strength = result["strength"]

            # Main score card
            st.markdown(f"""
            <div class="result-card" style="border-color:{color};">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:1rem;">
                    <div>
                        <div class="stat-label">Password Strength</div>
                        <div class="big-score" style="color:{color};">{strength}</div>
                        <div class="stat-label">Score: {score}/100</div>
                    </div>
                    <div style="text-align:right;">
                        <div class="stat-label">Est. Crack Time</div>
                        <div style="font-size:1.4rem; font-weight:700; color:{color};">{result['crack_time']}</div>
                        <div style="color:#64748b; font-size:0.8rem;">(at 10⁹ hashes/sec)</div>
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            st.progress(score / 100)

            # Metrics row
            m1, m2, m3, m4 = st.columns(4)
            with m1:
                st.metric("Length", result["length"])
            with m2:
                st.metric("Charset Size", result["charset_size"])
            with m3:
                st.metric("Shannon Entropy", f"{result['entropy']:.2f}")
            with m4:
                st.metric("Combo Entropy", f"{result['combo_entropy']:.0f} bits")

            # Character composition
            st.markdown("#### Character Composition")
            comp_cols = st.columns(4)
            components = [
                ("Lowercase", result["has_lower"], "a-z"),
                ("Uppercase", result["has_upper"], "A-Z"),
                ("Numbers", result["has_digit"], "0-9"),
                ("Special", result["has_special"], "!@#..."),
            ]
            for i, (name, present, chars) in enumerate(components):
                with comp_cols[i]:
                    icon = "✅" if present else "❌"
                    bg = "#0f2a1a" if present else "#2a0f0f"
                    st.markdown(f"""
                    <div style="background:{bg}; border-radius:8px; padding:0.8rem; text-align:center;">
                        <div style="font-size:1.5rem;">{icon}</div>
                        <div style="font-weight:600;">{name}</div>
                        <div style="color:#64748b; font-size:0.8rem;">{chars}</div>
                    </div>
                    """, unsafe_allow_html=True)

            # Patterns and common check
            if result["patterns_found"]:
                st.warning(f"⚠️ Patterns detected: {', '.join(result['patterns_found'])}")
            if result["is_common"]:
                st.error("🚨 This password appears in common password lists!")

            # Tips
            st.markdown("#### Improvement Tips")
            for tip in result["tips"]:
                icon = "✅" if "Excellent" in tip else "💡"
                st.markdown(f"- {icon} {tip}")

            # Save scan
            user = st.session_state.get("user")
            if user:
                add_scan(user["id"], "Password Analysis", "password_check",
                         f"Strength: {strength}", _strength_to_threat(strength), score)

    with tab2:
        st.markdown("#### Configure Password Generator")
        gen_length = st.slider("Password Length", min_value=8, max_value=64, value=20)
        c1, c2, c3 = st.columns(3)
        with c1:
            gen_upper = st.checkbox("Uppercase (A-Z)", value=True)
        with c2:
            gen_digits = st.checkbox("Digits (0-9)", value=True)
        with c3:
            gen_special = st.checkbox("Special (!@#...)", value=True)

        if "generated_password" not in st.session_state:
            st.session_state["generated_password"] = generate_password(gen_length, gen_upper, gen_digits, gen_special)

        if st.button("🎲 Generate New Password", use_container_width=True, type="primary"):
            st.session_state["generated_password"] = generate_password(gen_length, gen_upper, gen_digits, gen_special)

        gen_pass = st.session_state["generated_password"]
        st.code(gen_pass, language=None)

        gen_result = calculate_password_strength(gen_pass)
        if "error" not in gen_result:
            gen_score = gen_result["score"]
            gen_color = gen_result["color"]
            st.markdown(f"""
            <div style="background:#0d1117; border-radius:8px; padding:1rem; margin-top:0.5rem;">
                <span style="color:{gen_color}; font-weight:700;">{gen_result['strength']}</span>
                &nbsp;·&nbsp; Score: {gen_score}/100
                &nbsp;·&nbsp; Crack time: {gen_result['crack_time']}
                &nbsp;·&nbsp; Entropy: {gen_result['entropy']:.2f} bits
            </div>
            """, unsafe_allow_html=True)
        st.info("💡 Store your generated password in a trusted password manager like Bitwarden or 1Password.")


def _strength_to_threat(strength: str) -> str:
    return {"VERY WEAK": "CRITICAL", "WEAK": "HIGH", "FAIR": "MEDIUM",
            "STRONG": "LOW", "VERY STRONG": "SAFE"}.get(strength, "MEDIUM")
