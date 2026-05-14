"""
chatbot.py - Cybersecurity Q&A assistant
Uses Groq (free) or OpenAI to answer security questions.
Falls back to a built-in knowledge base if neither key is set.
"""

import streamlit as st
from config import (
    GROQ_API_KEY, GROQ_MODEL, GROQ_API_BASE, GROQ_MAX_TOKENS,
    OPENAI_API_KEY, OPENAI_MODEL, OPENAI_MAX_TOKENS,
    AI_PROXY_BASE_URL, AI_PROXY_KEY,
)

SYSTEM_PROMPT = """You are CyberShield AI, an expert cybersecurity assistant. 
You help users understand cybersecurity threats, explain attack techniques, 
suggest protective measures, and provide cyber awareness guidance.
Be concise, technical but accessible, and always emphasize safety.
Format responses clearly with bullet points where helpful.
Never assist with actual attacks or illegal activities."""

# Fallback knowledge base (used when no OpenAI key is available)
KNOWLEDGE_BASE = {
    "phishing": """**Phishing** is a social engineering attack where attackers impersonate trusted entities to steal credentials or data.

**Key indicators:**
- Urgent or threatening language
- Mismatched sender domains
- Suspicious links (hover to check)
- Requests for sensitive info

**Protection:**
- Enable MFA on all accounts
- Verify sender domains carefully
- Use email filtering services
- Report suspicious emails""",

    "ransomware": """**Ransomware** encrypts your files and demands payment for the decryption key.

**How it spreads:**
- Phishing emails with malicious attachments
- Unpatched software vulnerabilities
- Remote Desktop Protocol (RDP) attacks

**Protection:**
- Maintain offline backups (3-2-1 rule)
- Keep OS and software updated
- Disable RDP if not needed
- Use endpoint detection software""",

    "password": """**Password Security Best Practices:**

- Use passwords of 16+ characters
- Include uppercase, lowercase, digits, and symbols
- Never reuse passwords across sites
- Use a password manager (Bitwarden, 1Password)
- Enable Multi-Factor Authentication (MFA)
- Avoid personal info in passwords""",

    "vpn": """**VPN (Virtual Private Network)** encrypts your internet traffic and masks your IP address.

**When to use:**
- Public Wi-Fi networks
- When traveling
- To bypass geo-restrictions

**Limitations:**
- VPN doesn't make you anonymous
- Choose reputable providers (avoid free VPNs)
- Doesn't protect against malware""",

    "mfa": """**Multi-Factor Authentication (MFA)** adds an extra layer beyond passwords.

**Types:**
- SMS codes (least secure)
- Authenticator apps (Google Authenticator, Authy)
- Hardware keys (YubiKey) — most secure
- Biometrics

**Always enable MFA on:**
- Email accounts
- Banking
- Social media
- Cloud storage""",

    "malware": """**Malware** is malicious software designed to harm or exploit systems.

**Types:**
- Viruses — spread by attaching to files
- Trojans — disguise as legitimate software
- Spyware — silently collects data
- Adware — displays unwanted ads
- Ransomware — encrypts files for ransom

**Protection:**
- Keep OS and apps updated
- Use reputable antivirus
- Download only from trusted sources
- Avoid suspicious email attachments""",

    "sql injection": """**SQL Injection** exploits database query vulnerabilities to access unauthorized data.

**Example:** `' OR '1'='1` in a login form might bypass authentication.

**Prevention:**
- Use parameterized queries / prepared statements
- Validate and sanitize all inputs
- Apply principle of least privilege to DB accounts
- Use a Web Application Firewall (WAF)""",

    "social engineering": """**Social Engineering** manipulates people psychologically rather than exploiting technical vulnerabilities.

**Common tactics:**
- Pretexting (creating false scenarios)
- Baiting (offering something tempting)
- Quid pro quo (help in exchange for info)
- Tailgating (physical access)

**Defense:**
- Verify identities before sharing info
- Follow security policies strictly
- Cyber awareness training
- Zero trust approach""",

    "zero trust": """**Zero Trust** is a security model based on "never trust, always verify."

**Core principles:**
- Verify every user and device, every time
- Grant least-privilege access
- Assume breach — segment networks
- Monitor and log all activity

**Implementation:**
- MFA everywhere
- Identity-based access control
- Micro-segmentation
- Continuous monitoring""",

    "ddos": """**DDoS (Distributed Denial of Service)** floods a target with traffic to make it unavailable.

**Attack types:**
- Volume-based (UDP floods)
- Protocol attacks (SYN floods)
- Application layer (HTTP floods)

**Mitigation:**
- Use CDN services (Cloudflare)
- Rate limiting
- Traffic scrubbing services
- Anycast network diffusion""",
}

SUGGESTED_QUESTIONS = [
    "What is phishing and how do I avoid it?",
    "How does ransomware work?",
    "What makes a password strong?",
    "What is a VPN and do I need one?",
    "How does Multi-Factor Authentication work?",
    "What is SQL Injection?",
    "What is Social Engineering?",
    "What is Zero Trust security?",
    "How do I detect malware on my device?",
    "What is a DDoS attack?",
]


def get_ai_response(user_message: str, history: list) -> str:
    """Get response from Groq, OpenAI, AI proxy, or the built-in knowledge base."""
    if GROQ_API_KEY:
        return _groq_response(user_message, history)
    if OPENAI_API_KEY:
        return _openai_response(user_message, history)
    if AI_PROXY_BASE_URL and AI_PROXY_KEY:
        return _proxy_ai_response(user_message, history)
    return _knowledge_base_response(user_message)


def _build_messages(user_message: str, history: list) -> list:
    """Build the message list for the chat API."""
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    for h in history[-10:]:
        messages.append({"role": h["role"], "content": h["content"]})
    messages.append({"role": "user", "content": user_message})
    return messages


def _groq_response(user_message: str, history: list) -> str:
    """Query Groq API using the free Llama 3 model."""
    try:
        from openai import OpenAI
        client = OpenAI(api_key=GROQ_API_KEY, base_url=GROQ_API_BASE)
        response = client.chat.completions.create(
            model=GROQ_MODEL,
            messages=_build_messages(user_message, history),
            max_tokens=GROQ_MAX_TOKENS,
            temperature=0.7,
        )
        return response.choices[0].message.content
    except Exception as e:
        return f"❌ Groq API error: {str(e)}\n\nFalling back to knowledge base...\n\n" + _knowledge_base_response(user_message)


def _openai_response(user_message: str, history: list) -> str:
    """Query OpenAI API."""
    try:
        from openai import OpenAI
        client = OpenAI(api_key=OPENAI_API_KEY)
        response = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=_build_messages(user_message, history),
            max_tokens=OPENAI_MAX_TOKENS,
            temperature=0.7,
        )
        return response.choices[0].message.content
    except Exception as e:
        return f"❌ OpenAI API error: {str(e)}\n\nFalling back to knowledge base...\n\n" + _knowledge_base_response(user_message)


def _proxy_ai_response(user_message: str, history: list) -> str:
    """Query AI proxy (OpenAI-compatible endpoint)."""
    try:
        from openai import OpenAI
        client = OpenAI(api_key=AI_PROXY_KEY, base_url=AI_PROXY_BASE_URL)
        response = client.chat.completions.create(
            model="gpt-5-mini",
            messages=_build_messages(user_message, history),
            max_completion_tokens=500,
        )
        return response.choices[0].message.content
    except Exception as e:
        return f"❌ AI error: {str(e)}\n\nFalling back to knowledge base...\n\n" + _knowledge_base_response(user_message)


def _knowledge_base_response(user_message: str) -> str:
    """Match user query against knowledge base keywords."""
    msg_lower = user_message.lower()
    for keyword, response in KNOWLEDGE_BASE.items():
        if keyword in msg_lower:
            return response

    # Generic response for unknown queries
    return """I can help you with cybersecurity topics including:

🎣 **Phishing** — detecting and avoiding phishing attacks  
🦠 **Malware** — types and how to protect yourself  
🔑 **Passwords** — creating strong, secure passwords  
🌐 **VPN** — what it is and when to use it  
🔐 **MFA** — multi-factor authentication  
💉 **SQL Injection** — database attack prevention  
👤 **Social Engineering** — psychological manipulation tactics  
🛡️ **Zero Trust** — modern security architecture  
💥 **DDoS** — denial of service attacks  
💰 **Ransomware** — file encryption attacks  

**Try asking about any of these topics, or add your OpenAI API key for full AI-powered responses!**"""


def render_chatbot():
    """Render the AI cybersecurity assistant page."""
    st.markdown('<h2 class="module-title">🤖 AI Cybersecurity Assistant</h2>', unsafe_allow_html=True)

    if GROQ_API_KEY:
        st.success("✅ Powered by Groq (Llama 3) — Free AI responses enabled")
    elif OPENAI_API_KEY:
        st.success("✅ Powered by OpenAI GPT — Full AI responses enabled")
    elif AI_PROXY_BASE_URL and AI_PROXY_KEY:
        st.success("✅ AI Assistant — Full AI responses enabled")
    else:
        st.info("💡 Running in knowledge base mode. Add a free GROQ_API_KEY from console.groq.com to enable full AI responses.")

    # Initialize chat history
    if "chat_history" not in st.session_state:
        st.session_state["chat_history"] = []

    # Suggested questions
    with st.expander("💡 Suggested Questions", expanded=len(st.session_state["chat_history"]) == 0):
        cols = st.columns(2)
        for i, q in enumerate(SUGGESTED_QUESTIONS):
            with cols[i % 2]:
                if st.button(q, key=f"suggested_{i}", use_container_width=True):
                    st.session_state["pending_question"] = q

    # Display chat history
    chat_container = st.container()
    with chat_container:
        for msg in st.session_state["chat_history"]:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])

    # Handle suggested question
    pending = st.session_state.pop("pending_question", None)

    # Chat input
    user_input = st.chat_input("Ask anything about cybersecurity...")
    if pending:
        user_input = pending

    if user_input:
        # Add user message
        st.session_state["chat_history"].append({"role": "user", "content": user_input})
        with st.chat_message("user"):
            st.markdown(user_input)

        # Get AI response
        with st.chat_message("assistant"):
            with st.spinner("Thinking..."):
                response = get_ai_response(user_input, st.session_state["chat_history"][:-1])
            st.markdown(response)

        st.session_state["chat_history"].append({"role": "assistant", "content": response})
        st.rerun()

    # Clear chat button
    if st.session_state["chat_history"]:
        if st.button("🗑️ Clear Chat", use_container_width=False):
            st.session_state["chat_history"] = []
            st.rerun()
