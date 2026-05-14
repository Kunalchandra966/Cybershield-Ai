"""
awareness.py - Cyber awareness and education module
Contains security tips, real-world scam examples, fake URL exercises,
and an interactive quiz to test user knowledge.
"""

import random
import streamlit as st

SECURITY_TIPS = [
    {
        "category": "Passwords",
        "icon": "🔑",
        "tip": "Use a unique password for every account. A password manager makes this effortless.",
        "detail": "Reusing passwords means one breach compromises all your accounts. Tools like Bitwarden (free) or 1Password generate and store unique passwords.",
    },
    {
        "category": "Phishing",
        "icon": "🎣",
        "tip": "Always verify the sender's email domain before clicking links.",
        "detail": "Phishing emails mimic trusted brands. 'paypa1-support@gmail.com' is NOT PayPal. Always check the full sender address and hover over links before clicking.",
    },
    {
        "category": "Software Updates",
        "icon": "🔄",
        "tip": "Enable automatic updates for your OS and all software.",
        "detail": "The majority of successful cyberattacks exploit known vulnerabilities that already have patches available. Update promptly — especially security patches.",
    },
    {
        "category": "MFA",
        "icon": "🔐",
        "tip": "Enable Multi-Factor Authentication on every account that supports it.",
        "detail": "MFA stops 99.9% of account takeover attacks. Use an authenticator app (Google Authenticator, Authy) rather than SMS for better security.",
    },
    {
        "category": "Public Wi-Fi",
        "icon": "📶",
        "tip": "Never access sensitive accounts on public Wi-Fi without a VPN.",
        "detail": "Public Wi-Fi networks can be monitored. A VPN encrypts your traffic. At minimum, ensure sites use HTTPS (padlock icon) before entering credentials.",
    },
    {
        "category": "Backups",
        "icon": "💾",
        "tip": "Follow the 3-2-1 backup rule: 3 copies, 2 different media, 1 offsite.",
        "detail": "Ransomware can encrypt your files within minutes. Offline backups (external drive, encrypted cloud) are your last line of defense.",
    },
    {
        "category": "Privacy",
        "icon": "👁️",
        "tip": "Audit app permissions regularly — revoke what isn't necessary.",
        "detail": "Many apps request access to contacts, location, camera, and microphone unnecessarily. Review permissions in your phone's settings monthly.",
    },
    {
        "category": "Social Media",
        "icon": "📱",
        "tip": "Oversharing on social media fuels targeted social engineering attacks.",
        "detail": "Attackers harvest birthdays, pet names, schools, and locations from social profiles to answer security questions and craft convincing phishing messages.",
    },
]

SCAM_EXAMPLES = [
    {
        "name": "Tech Support Scam",
        "description": "You receive a call or pop-up from 'Microsoft Support' claiming your computer is infected. They ask for remote access and payment.",
        "red_flags": ["Unsolicited contact", "Urgency and fear tactics", "Request for remote access", "Asking for gift cards"],
        "how_to_handle": "Hang up. Microsoft never calls unsolicited. Close pop-ups by using Task Manager, not the pop-up's buttons.",
        "severity": "HIGH",
    },
    {
        "name": "Fake Prize / Lottery Scam",
        "description": "'Congratulations! You've won $1,000,000. Just pay a small processing fee to claim your prize.'",
        "red_flags": ["You didn't enter any contest", "Requires upfront payment", "Requests personal info", "Lottery you 'won' via email"],
        "how_to_handle": "Delete and ignore. Legitimate prizes never require upfront fees. Report to your country's consumer protection agency.",
        "severity": "MEDIUM",
    },
    {
        "name": "CEO / Business Email Compromise",
        "description": "An email appearing to come from your CEO urgently asks you to wire money or buy gift cards immediately.",
        "red_flags": ["Urgency and secrecy", "Unusual request from authority", "Slight email domain change (CEO@company-corp.com)"],
        "how_to_handle": "Always verify financial requests via phone/in-person. Implement dual-approval for wire transfers.",
        "severity": "CRITICAL",
    },
    {
        "name": "Romance Scam",
        "description": "An attractive profile on dating sites builds a relationship over months, then creates a crisis needing money.",
        "red_flags": ["Never meets in person", "Always has emergencies", "Quickly asks for money/gift cards"],
        "how_to_handle": "Reverse image search their photos. Never send money to someone you haven't met in person.",
        "severity": "HIGH",
    },
    {
        "name": "Phishing Email",
        "description": "An email from 'your bank' says your account is compromised and you must verify your details immediately.",
        "red_flags": ["Generic greeting ('Dear Customer')", "Mismatched domain", "Urgent language", "Suspicious link"],
        "how_to_handle": "Go directly to your bank's website by typing the URL. Never click email links for sensitive accounts.",
        "severity": "HIGH",
    },
]

QUIZ_QUESTIONS = [
    {
        "question": "You receive an email from 'amazon-security@gmail.com' asking you to confirm your password. What should you do?",
        "options": ["Enter your password — it looks official", "Click the link and verify", "Delete/report it — Amazon uses @amazon.com, not Gmail", "Forward it to friends"],
        "answer": 2,
        "explanation": "Amazon's official emails come from @amazon.com domains. Any security email from a Gmail address is phishing.",
    },
    {
        "question": "Which password is the STRONGEST?",
        "options": ["P@ssword123", "john1990", "Tr!gger-Cascade-91-Bolt", "admin"],
        "answer": 2,
        "explanation": "A long passphrase with random words and symbols has extremely high entropy and is much harder to crack than short passwords, even with complexity rules.",
    },
    {
        "question": "What does HTTPS indicate about a website?",
        "options": ["The site is completely safe and trustworthy", "Your connection to the site is encrypted", "The site has been verified as legitimate", "Both B and C"],
        "answer": 1,
        "explanation": "HTTPS only means the connection is encrypted — it says nothing about whether the site itself is legitimate. Phishing sites can and do use HTTPS.",
    },
    {
        "question": "You find a USB drive in the parking lot. What's the safest action?",
        "options": ["Plug it in to see whose it is", "Give it to IT/security without plugging it in", "Plug it into an air-gapped computer", "Throw it away immediately"],
        "answer": 1,
        "explanation": "USB drives can contain malware that auto-executes on connection ('BadUSB' attacks). Always hand unknown drives to IT security.",
    },
    {
        "question": "What is the best defense against ransomware?",
        "options": ["Paying the ransom quickly", "Having offline, tested backups", "Installing antivirus only", "Disconnecting from the internet"],
        "answer": 1,
        "explanation": "Offline backups are the only guaranteed way to recover from ransomware without paying. Antivirus helps detect threats but isn't foolproof.",
    },
    {
        "question": "Which MFA method is the MOST secure?",
        "options": ["SMS text message code", "Email code", "Authenticator app (TOTP)", "Hardware security key (FIDO2)"],
        "answer": 3,
        "explanation": "Hardware security keys (YubiKey, etc.) using FIDO2/WebAuthn are immune to phishing. Authenticator apps are second best. SMS is vulnerable to SIM swapping.",
    },
    {
        "question": "Social engineering primarily exploits:",
        "options": ["Software vulnerabilities", "Human psychology and trust", "Network protocols", "Encryption weaknesses"],
        "answer": 1,
        "explanation": "Social engineering bypasses technical defenses entirely by manipulating people. It exploits trust, authority, urgency, and fear rather than technical flaws.",
    },
    {
        "question": "What is the 3-2-1 backup rule?",
        "options": ["3 antivirus programs, 2 firewalls, 1 VPN", "3 copies, 2 different media, 1 offsite", "Backup every 3-2-1 days", "3 cloud services, 2 local, 1 encrypted"],
        "answer": 1,
        "explanation": "3 copies (1 primary + 2 backups), on 2 different types of media, with 1 copy stored offsite (e.g., cloud). This protects against hardware failure, ransomware, and physical disasters.",
    },
]

FAKE_VS_REAL = [
    {
        "real": "https://www.paypal.com/signin",
        "fake": "http://paypa1-secure.ml/signin",
        "differences": ["Real uses HTTPS; fake uses HTTP", "Real domain: paypal.com; fake: paypa1-secure.ml", "Fake uses number '1' instead of letter 'l'", "Fake uses unfamiliar TLD (.ml)", "Real has simple path; fake adds 'secure' to seem trustworthy"],
    },
    {
        "real": "https://accounts.google.com/v3/signin",
        "fake": "http://google-account-security.tk/v3/signin",
        "differences": ["Real: accounts.google.com; fake: google-account-security.tk", "Fake uses HTTP; real uses HTTPS", "Fake uses .tk TLD (common in phishing)", "Real subdomain is 'accounts'; fake uses full words for false legitimacy"],
    },
    {
        "real": "https://www.amazon.com/s?k=laptop",
        "fake": "http://amaz0n-prime-deals.xyz/s?k=laptop",
        "differences": ["Real: amazon.com; fake: amaz0n-prime-deals.xyz", "Fake uses '0' instead of 'o' in 'amazon'", "Fake uses .xyz TLD; real uses .com", "Fake adds 'prime-deals' to seem attractive", "Fake uses HTTP; real uses HTTPS"],
    },
]


def render_awareness_center():
    """Render the Cyber Awareness Center page."""
    st.markdown('<h2 class="module-title">🎓 Cyber Awareness Center</h2>', unsafe_allow_html=True)
    st.markdown("Build your cybersecurity knowledge with tips, scam examples, URL analysis, and an interactive quiz.")

    tab1, tab2, tab3, tab4 = st.tabs(["💡 Security Tips", "⚠️ Scam Examples", "🔗 Fake vs Real URLs", "🧠 Quiz"])

    with tab1:
        _render_security_tips()

    with tab2:
        _render_scam_examples()

    with tab3:
        _render_fake_vs_real()

    with tab4:
        _render_quiz()


def _render_security_tips():
    st.markdown("### Essential Security Tips")
    for tip in SECURITY_TIPS:
        with st.expander(f"{tip['icon']} [{tip['category']}] {tip['tip']}"):
            st.markdown(tip["detail"])


def _render_scam_examples():
    st.markdown("### Common Scam Tactics")
    for scam in SCAM_EXAMPLES:
        severity_colors = {"MEDIUM": "#f59e0b", "HIGH": "#ef4444", "CRITICAL": "#dc2626"}
        color = severity_colors.get(scam["severity"], "#94a3b8")
        with st.expander(f"🚨 {scam['name']} — Severity: {scam['severity']}"):
            st.markdown(f"**Description:** {scam['description']}")
            st.markdown("**Red Flags:**")
            for flag in scam["red_flags"]:
                st.markdown(f"- 🚩 {flag}")
            st.markdown(f"**How to Handle:** {scam['how_to_handle']}")


def _render_fake_vs_real():
    st.markdown("### Spot the Phishing URL")
    st.markdown("Learn to identify the subtle differences between legitimate and fake URLs.")

    for i, example in enumerate(FAKE_VS_REAL, 1):
        st.markdown(f"#### Example {i}")
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("""
            <div style="background:#0f2a1a; border:1px solid #22c55e; border-radius:8px; padding:1rem;">
                <div style="color:#22c55e; font-weight:700; margin-bottom:0.5rem;">✅ REAL URL</div>
            """, unsafe_allow_html=True)
            st.code(example["real"], language=None)
            st.markdown("</div>", unsafe_allow_html=True)
        with col2:
            st.markdown("""
            <div style="background:#2a0f0f; border:1px solid #ef4444; border-radius:8px; padding:1rem;">
                <div style="color:#ef4444; font-weight:700; margin-bottom:0.5rem;">🚨 PHISHING URL</div>
            """, unsafe_allow_html=True)
            st.code(example["fake"], language=None)
            st.markdown("</div>", unsafe_allow_html=True)

        with st.expander("🔍 See the differences"):
            for diff in example["differences"]:
                st.markdown(f"- {diff}")
        st.markdown("---")


def _render_quiz():
    st.markdown("### Cybersecurity Quiz")
    st.markdown("Test your knowledge with 8 questions on real-world cybersecurity scenarios.")

    if "quiz_state" not in st.session_state:
        st.session_state["quiz_state"] = {
            "current": 0,
            "score": 0,
            "answered": [],
            "started": False,
        }

    qs = st.session_state["quiz_state"]

    if not qs["started"]:
        st.markdown(f"**{len(QUIZ_QUESTIONS)} questions** | Multiple choice | Instant feedback")
        if st.button("🚀 Start Quiz", use_container_width=True, type="primary"):
            qs["started"] = True
            qs["current"] = 0
            qs["score"] = 0
            qs["answered"] = []
            st.rerun()
        return

    idx = qs["current"]

    if idx >= len(QUIZ_QUESTIONS):
        # Results
        score = qs["score"]
        total = len(QUIZ_QUESTIONS)
        pct = score / total * 100

        if pct >= 80:
            grade_color = "#22c55e"
            grade = "Security Expert! 🏆"
        elif pct >= 60:
            grade_color = "#f59e0b"
            grade = "Security Aware 👍"
        else:
            grade_color = "#ef4444"
            grade = "Needs Improvement 📚"

        st.markdown(f"""
        <div class="result-card" style="border-color:{grade_color}; text-align:center;">
            <div class="big-score" style="color:{grade_color};">{score}/{total}</div>
            <div style="font-size:1.3rem; font-weight:600; color:{grade_color};">{grade}</div>
            <div style="color:#94a3b8; margin-top:0.5rem;">{pct:.0f}% correct</div>
        </div>
        """, unsafe_allow_html=True)

        # Show review
        with st.expander("📋 Review Answers"):
            for i, (q_idx, user_ans) in enumerate(qs["answered"]):
                q = QUIZ_QUESTIONS[q_idx]
                correct = user_ans == q["answer"]
                icon = "✅" if correct else "❌"
                st.markdown(f"**Q{i+1}. {q['question']}**")
                st.markdown(f"{icon} Your answer: *{q['options'][user_ans]}*")
                if not correct:
                    st.markdown(f"✅ Correct: *{q['options'][q['answer']]}*")
                st.markdown(f"💡 {q['explanation']}")
                st.markdown("---")

        if st.button("🔄 Retake Quiz", use_container_width=True):
            qs["started"] = False
            qs["current"] = 0
            qs["score"] = 0
            qs["answered"] = []
            st.rerun()
        return

    q = QUIZ_QUESTIONS[idx]
    st.markdown(f"**Question {idx+1} of {len(QUIZ_QUESTIONS)}**")
    st.progress((idx) / len(QUIZ_QUESTIONS))
    st.markdown(f"### {q['question']}")

    answer_key = f"quiz_answer_{idx}"
    selected = st.radio("Choose your answer:", q["options"], key=answer_key, index=None)

    if st.button("Submit Answer", use_container_width=True, type="primary") and selected is not None:
        user_ans = q["options"].index(selected)
        correct = user_ans == q["answer"]
        if correct:
            st.success(f"✅ Correct! {q['explanation']}")
            qs["score"] += 1
        else:
            st.error(f"❌ Incorrect. Correct answer: **{q['options'][q['answer']]}**\n\n{q['explanation']}")
        qs["answered"].append((idx, user_ans))

        if st.button("Next Question →", use_container_width=True):
            qs["current"] += 1
            st.rerun()
    elif selected is not None and len(qs["answered"]) > idx:
        # Already answered this question
        qs["current"] += 1
        st.rerun()
