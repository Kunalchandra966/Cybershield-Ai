"""
phishing_detector.py - URL phishing analysis module
Uses a Random Forest classifier trained on URL features to detect phishing links.
Also queries VirusTotal for live threat intelligence when an API key is available.
"""

import re
import math
import os
import joblib
import numpy as np
import streamlit as st
import requests
import tldextract
from datetime import datetime
from config import MODEL_PATH, VIRUSTOTAL_API_KEY, VIRUSTOTAL_API_BASE
from utils.helpers import calculate_entropy, is_valid_url, extract_domain


# ── Known shortener domains ───────────────────────────────────────────────────
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "buff.ly", "short.link", "tiny.cc", "is.gd", "cli.gs",
    "bc.vc", "cutt.ly", "rb.gy",
}

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "account", "secure", "update",
    "confirm", "bank", "paypal", "ebay", "amazon", "support",
    "password", "credential", "webscr", "free", "winner", "click",
    "prize", "urgent", "limited", "offer", "suspend", "blocked",
]


def extract_url_features(url: str) -> list:
    """Extract 18 numerical features from a URL for ML classification."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    ext = tldextract.extract(url)
    domain = ext.domain
    suffix = ext.suffix
    subdomain = ext.subdomain
    full_domain = f"{domain}.{suffix}" if suffix else domain

    features = [
        len(url),                                            # 0  URL length
        url.count("."),                                     # 1  dot count
        url.count("-"),                                     # 2  dash count
        url.count("@"),                                     # 3  @ symbol
        url.count("//"),                                    # 4  double slash
        1 if "https" in url[:8] else 0,                    # 5  HTTPS flag
        len(subdomain.split(".")) if subdomain else 0,      # 6  subdomain depth
        len(domain),                                        # 7  domain length
        1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0, # 8  has IP
        url.count("?"),                                     # 9  query params
        url.count("="),                                     # 10 equals signs
        url.count("%"),                                     # 11 percent encoding
        sum(1 for w in SUSPICIOUS_WORDS if w in url.lower()), # 12 suspicious words
        1 if full_domain in URL_SHORTENERS else 0,          # 13 is shortener
        calculate_entropy(url),                             # 14 URL entropy
        len(url.split("/")),                                # 15 path depth
        url.count("~"),                                     # 16 tilde
        1 if re.search(r'\d{5,}', url) else 0,             # 17 long digit run
    ]
    return features


def _generate_training_data() -> tuple:
    """Generate synthetic phishing / legit URL training data."""
    legit_urls = [
        "https://www.google.com/search?q=python",
        "https://github.com/openai/gpt-4",
        "https://stackoverflow.com/questions/123",
        "https://en.wikipedia.org/wiki/Cybersecurity",
        "https://www.amazon.com/s?k=laptop",
        "https://mail.google.com/mail/u/0/",
        "https://www.youtube.com/watch?v=abc123",
        "https://reddit.com/r/technology",
        "https://microsoft.com/en-us/windows",
        "https://apple.com/iphone",
        "https://linkedin.com/in/johndoe",
        "https://twitter.com/elonmusk",
        "https://facebook.com/groups/dev",
        "https://instagram.com/nasa",
        "https://netflix.com/browse",
        "https://spotify.com/us",
        "https://dropbox.com/home",
        "https://notion.so/workspace",
        "https://slack.com/intl/en-us",
        "https://zoom.us/meetings",
    ]
    phishing_urls = [
        "http://paypa1-account-verify.tk/login?id=12345",
        "http://192.168.1.105/amazon-login/verify.php",
        "http://secure-bank-update.ml/signin.html",
        "http://bit.ly/free-iphone-winner-click",
        "http://gooog1e.com/account-suspended",
        "http://amaz0n-prime-free.xyz/verify",
        "http://login-ebay-secure.info/signin",
        "http://www.paypal-secure-update.com/user/confirm",
        "http://faceb00k-security.ml/checkpoint",
        "http://netflix-payment-update.tk/billing",
        "http://192.0.2.1/banking/signin",
        "http://update-your-account-info.com/password",
        "http://win-prize-now.ml/claim?token=abc",
        "http://urgent-account-suspend.xyz/restore",
        "http://clickhere.free.winner.com/prize-claim",
    ]

    rng = np.random.default_rng(42)

    X, y = [], []

    # Legit features (augment with variations)
    for url in legit_urls:
        X.append(extract_url_features(url))
        y.append(0)

    for _ in range(300):
        base = legit_urls[rng.integers(len(legit_urls))]
        path = "/" + "".join(rng.choice(list("abcdefghijklmnopqrstuvwxyz"), 8))
        X.append(extract_url_features(base + path))
        y.append(0)

    for url in phishing_urls:
        X.append(extract_url_features(url))
        y.append(1)

    for _ in range(300):
        base = phishing_urls[rng.integers(len(phishing_urls))]
        extra = f"?id={rng.integers(99999)}&token={''.join(rng.choice(list('abcdef'), 12))}"
        X.append(extract_url_features(base + extra))
        y.append(1)

    return np.array(X), np.array(y)


@st.cache_resource(show_spinner=False)
def load_or_train_model():
    """Load saved model or train a fresh one."""
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)

    if os.path.exists(MODEL_PATH):
        try:
            return joblib.load(MODEL_PATH)
        except Exception:
            pass

    X, y = _generate_training_data()
    model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(n_estimators=200, max_depth=12,
                                       random_state=42, n_jobs=-1)),
    ])
    model.fit(X, y)
    joblib.dump(model, MODEL_PATH)
    return model


def analyze_url(url: str) -> dict:
    """
    Full phishing analysis of a URL.
    Returns confidence score, threat level, and feature breakdown.
    """
    url = url.strip()
    if not url:
        return {"error": "Empty URL provided."}

    if not url.startswith(("http://", "https://")):
        url_for_analysis = "http://" + url
    else:
        url_for_analysis = url

    model = load_or_train_model()
    features = extract_url_features(url_for_analysis)
    proba = model.predict_proba([features])[0]
    phishing_prob = float(proba[1])
    threat_score = round(phishing_prob * 100, 1)

    ext = tldextract.extract(url_for_analysis)
    domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
    is_https = url_for_analysis.startswith("https://")
    is_shortener = domain in URL_SHORTENERS
    has_ip = bool(re.search(r'\d+\.\d+\.\d+\.\d+', url_for_analysis))
    suspicious_word_matches = [w for w in SUSPICIOUS_WORDS if w in url_for_analysis.lower()]
    url_entropy = calculate_entropy(url_for_analysis)

    if threat_score < 20:
        threat_level = "SAFE"
    elif threat_score < 40:
        threat_level = "LOW"
    elif threat_score < 65:
        threat_level = "MEDIUM"
    elif threat_score < 85:
        threat_level = "HIGH"
    else:
        threat_level = "CRITICAL"

    # Detailed checks
    checks = {
        "HTTPS Enabled": ("✅ Secure", True) if is_https else ("⚠️ No HTTPS", False),
        "URL Shortener": ("🚨 Detected", False) if is_shortener else ("✅ Not a shortener", True),
        "IP Address in URL": ("🚨 IP detected (suspicious)", False) if has_ip else ("✅ Domain-based", True),
        "Suspicious Keywords": (
            f"🚨 Found: {', '.join(suspicious_word_matches[:3])}", False
        ) if suspicious_word_matches else ("✅ None found", True),
        "URL Length": (
            f"⚠️ Long URL ({len(url_for_analysis)} chars)", False
        ) if len(url_for_analysis) > 100 else (f"✅ Normal ({len(url_for_analysis)} chars)", True),
        "URL Entropy": (
            f"⚠️ High entropy ({url_entropy:.2f})", False
        ) if url_entropy > 4.5 else (f"✅ Normal ({url_entropy:.2f})", True),
        "Domain": (f"🌐 {domain}", True),
        "Subdomain Depth": (
            f"⚠️ {len(ext.subdomain.split('.'))} levels deep", False
        ) if ext.subdomain and len(ext.subdomain.split(".")) > 2 else (
            f"✅ Normal", True
        ),
    }

    # VirusTotal lookup (if API key available)
    vt_results = None
    if VIRUSTOTAL_API_KEY:
        vt_results = _virustotal_lookup(url_for_analysis)

    return {
        "url": url,
        "domain": domain,
        "threat_score": threat_score,
        "threat_level": threat_level,
        "phishing_probability": phishing_prob,
        "is_https": is_https,
        "is_shortener": is_shortener,
        "has_ip": has_ip,
        "suspicious_words": suspicious_word_matches,
        "url_entropy": url_entropy,
        "checks": checks,
        "virustotal": vt_results,
        "features": features,
        "recommendations": _get_recommendations(threat_level, checks),
    }


def _virustotal_lookup(url: str) -> dict | None:
    """Query VirusTotal API for URL reputation."""
    try:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        resp = requests.get(
            f"{VIRUSTOTAL_API_BASE}/urls/{url_id}",
            headers=headers,
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "clean": stats.get("harmless", 0),
                "total": sum(stats.values()),
            }
    except Exception:
        pass
    return None


def _get_recommendations(threat_level: str, checks: dict) -> list[str]:
    """Generate actionable recommendations based on threat level."""
    recs = []
    if threat_level in ("HIGH", "CRITICAL"):
        recs.append("🚫 Do NOT visit or share this URL.")
        recs.append("🛡️ Report this URL to your security team.")
    if not checks.get("HTTPS Enabled", (None, True))[1]:
        recs.append("🔒 Avoid entering credentials on non-HTTPS sites.")
    if not checks.get("URL Shortener", (None, True))[1]:
        recs.append("🔍 Always expand short URLs before clicking.")
    if not checks.get("IP Address in URL", (None, True))[1]:
        recs.append("⚠️ Legitimate services use domain names, not IP addresses.")
    if not checks.get("Suspicious Keywords", (None, True))[1]:
        recs.append("🎣 Phishing sites often use urgency and authority keywords.")
    if not recs:
        recs.append("✅ This URL appears to be safe. Always stay vigilant!")
    return recs


def render_phishing_detector():
    """Render the phishing URL detector page."""
    st.markdown('<h2 class="module-title">🎣 AI Phishing URL Detector</h2>', unsafe_allow_html=True)
    st.markdown("Analyze any URL with machine learning to detect phishing attempts, suspicious patterns, and threat indicators.")

    # Load model in background
    with st.spinner("Loading ML model..."):
        load_or_train_model()

    url_input = st.text_input(
        "Enter URL to analyze",
        placeholder="https://example.com or paste any suspicious link...",
        help="The ML model analyzes 18 URL features to detect phishing patterns."
    )

    col1, col2 = st.columns([3, 1])
    with col1:
        analyze_btn = st.button("🔍 Analyze URL", use_container_width=True, type="primary")
    with col2:
        demo_btn = st.button("📋 Demo", use_container_width=True)

    if demo_btn:
        url_input = "http://paypa1-secure-account-verify.ml/signin?ref=urgent"
        st.session_state["phishing_demo_url"] = url_input

    if "phishing_demo_url" in st.session_state:
        url_input = st.session_state["phishing_demo_url"]
        analyze_btn = True

    if analyze_btn and url_input:
        with st.spinner("🔍 Analyzing URL..."):
            result = analyze_url(url_input)

        if "error" in result:
            st.error(result["error"])
            return

        # Threat score display
        score = result["threat_score"]
        level = result["threat_level"]
        color = {"SAFE": "#22c55e", "LOW": "#84cc16", "MEDIUM": "#f59e0b",
                 "HIGH": "#ef4444", "CRITICAL": "#dc2626"}.get(level, "#94a3b8")

        st.markdown(f"""
        <div class="result-card" style="border-color:{color};">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;">
                <div>
                    <div class="stat-label">Threat Score</div>
                    <div class="big-score" style="color:{color};">{score}/100</div>
                    <div class="threat-badge" style="background:{color}20; color:{color}; border:1px solid {color};">
                        {level}
                    </div>
                </div>
                <div style="text-align:right;">
                    <div class="stat-label">Domain</div>
                    <div style="font-size:1.1rem; font-weight:600;">{result['domain']}</div>
                    <div style="color:#64748b; font-size:0.85rem;">Phishing Probability: {result['phishing_probability']*100:.1f}%</div>
                </div>
            </div>
        </div>
        """, unsafe_allow_html=True)

        # Progress bar visual
        st.progress(score / 100)

        # Checks grid
        st.markdown("#### Security Checks")
        checks = result["checks"]
        items = list(checks.items())
        cols = st.columns(2)
        for i, (check_name, (status_text, is_good)) in enumerate(items):
            with cols[i % 2]:
                bg = "#0f2a1a" if is_good else "#2a0f0f"
                st.markdown(f"""
                <div style="background:{bg}; border-radius:8px; padding:0.7rem 1rem; margin:0.3rem 0;">
                    <div style="font-size:0.75rem; color:#94a3b8;">{check_name}</div>
                    <div style="font-size:0.9rem; font-weight:500;">{status_text}</div>
                </div>
                """, unsafe_allow_html=True)

        # VirusTotal results
        if result["virustotal"]:
            vt = result["virustotal"]
            st.markdown("#### VirusTotal Results")
            v1, v2, v3, v4 = st.columns(4)
            with v1:
                st.metric("🔴 Malicious", vt["malicious"])
            with v2:
                st.metric("🟡 Suspicious", vt["suspicious"])
            with v3:
                st.metric("🟢 Clean", vt["clean"])
            with v4:
                st.metric("🔍 Total Engines", vt["total"])
        elif VIRUSTOTAL_API_KEY == "":
            st.info("💡 Add your VirusTotal API key in Secrets to enable live threat intelligence.")

        # Recommendations
        st.markdown("#### Recommendations")
        for rec in result["recommendations"]:
            st.markdown(f"- {rec}")

        # Save to history
        from utils.db import add_scan
        user = st.session_state.get("user")
        if user:
            add_scan(user["id"], "Phishing Detection", url_input,
                     f"Threat: {level}", level, score)

        # Clear demo state
        st.session_state.pop("phishing_demo_url", None)
