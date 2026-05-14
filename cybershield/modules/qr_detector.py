"""
qr_detector.py - QR code phishing detector
Decodes QR codes from uploaded images using pyzbar and then
runs the extracted URLs through the phishing detection pipeline.
"""

import io
import streamlit as st
from PIL import Image
from utils.db import add_scan


def decode_qr_code(image_bytes: bytes) -> list[str]:
    """Attempt to decode QR code using pyzbar, fallback to zxing-style."""
    urls = []
    try:
        from pyzbar.pyzbar import decode as pyzbar_decode
        img = Image.open(io.BytesIO(image_bytes))
        decoded = pyzbar_decode(img)
        for d in decoded:
            data = d.data.decode("utf-8", errors="replace")
            urls.append(data)
    except ImportError:
        # pyzbar not available — try basic approach
        urls.append("pyzbar not installed; install it for full QR support")
    except Exception as e:
        urls.append(f"Decode error: {str(e)}")
    return urls


def render_qr_detector():
    """Render the QR code phishing detector page."""
    st.markdown('<h2 class="module-title">📷 QR Code Phishing Detector</h2>', unsafe_allow_html=True)
    st.markdown("Upload a QR code image to extract and analyze embedded URLs for phishing threats.")

    uploaded = st.file_uploader(
        "Upload QR code image",
        type=["png", "jpg", "jpeg", "bmp", "gif", "webp"],
        help="Upload any image containing a QR code."
    )

    if uploaded:
        image_bytes = uploaded.read()
        img = Image.open(io.BytesIO(image_bytes))

        col1, col2 = st.columns([1, 2])
        with col1:
            st.image(img, caption="Uploaded QR Code", use_container_width=True)

        with col2:
            with st.spinner("🔍 Decoding QR code..."):
                decoded_list = decode_qr_code(image_bytes)

            if not decoded_list:
                st.warning("⚠️ No QR code detected in the image. Try a clearer image.")
            else:
                for idx, decoded_data in enumerate(decoded_list, 1):
                    st.markdown(f"#### Decoded Data #{idx}")
                    st.code(decoded_data, language=None)

                    # Check if it looks like a URL
                    if decoded_data.startswith(("http://", "https://", "www.")):
                        st.markdown("**Running URL phishing analysis...**")
                        from modules.phishing_detector import analyze_url
                        with st.spinner("Analyzing embedded URL..."):
                            url_result = analyze_url(decoded_data)

                        if "error" not in url_result:
                            score = url_result["threat_score"]
                            level = url_result["threat_level"]
                            color = {"SAFE": "#22c55e", "LOW": "#84cc16", "MEDIUM": "#f59e0b",
                                     "HIGH": "#ef4444", "CRITICAL": "#dc2626"}.get(level, "#94a3b8")

                            st.markdown(f"""
                            <div class="result-card" style="border-color:{color}; margin-top:1rem;">
                                <div style="display:flex; justify-content:space-between; align-items:center;">
                                    <div>
                                        <div class="stat-label">URL Threat Score</div>
                                        <div class="big-score" style="color:{color}; font-size:2rem;">{score}/100</div>
                                    </div>
                                    <div class="threat-badge" style="background:{color}20; color:{color}; border:1px solid {color}; font-size:1rem; padding:0.4rem 1rem;">
                                        {level}
                                    </div>
                                </div>
                                <div style="margin-top:0.8rem; color:#94a3b8; font-size:0.85rem; word-break:break-all;">
                                    {decoded_data}
                                </div>
                            </div>
                            """, unsafe_allow_html=True)

                            st.markdown("**Security Checks:**")
                            for check_name, (status, _) in url_result["checks"].items():
                                st.markdown(f"- **{check_name}**: {status}")

                            st.markdown("**Recommendations:**")
                            for rec in url_result["recommendations"]:
                                st.markdown(f"- {rec}")

                            # Save history
                            user = st.session_state.get("user")
                            if user:
                                add_scan(user["id"], "QR Analysis", decoded_data[:200],
                                         f"Threat: {level}", level, score)
                    elif "pyzbar not installed" in decoded_data:
                        st.error("pyzbar library is not available. Please install it with: `pip install pyzbar`")
                        st.info("On Linux, you may also need: `sudo apt-get install libzbar0`")
                    else:
                        st.info(f"Decoded content doesn't appear to be a URL: `{decoded_data}`")
                        st.markdown("✅ No URL threat analysis needed for non-URL content.")
