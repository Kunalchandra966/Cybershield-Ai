"""
config.py - Application configuration
Loads API keys and settings from environment variables.
"""

import os

# API keys (loaded from environment)
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")

# AI proxy (OpenAI-compatible endpoint — optional)
AI_PROXY_BASE_URL = os.environ.get("AI_INTEGRATIONS_OPENAI_BASE_URL", "")
AI_PROXY_KEY = os.environ.get("AI_INTEGRATIONS_OPENAI_API_KEY", "")

# App settings
APP_NAME = "CyberShield AI"
APP_VERSION = "1.0.0"
DB_PATH = os.path.join(os.path.dirname(__file__), "database", "users.db")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "models", "phishing_model.pkl")
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")

SESSION_TIMEOUT_MINUTES = 60

# VirusTotal
VIRUSTOTAL_API_BASE = "https://www.virustotal.com/api/v3"

# Groq (free AI — preferred)
GROQ_MODEL = "llama3-8b-8192"
GROQ_API_BASE = "https://api.groq.com/openai/v1"
GROQ_MAX_TOKENS = 500

# OpenAI (paid fallback)
OPENAI_MODEL = "gpt-4o-mini"
OPENAI_MAX_TOKENS = 500

# Password rules
MIN_PASSWORD_LENGTH = 8
COMMON_PASSWORDS_SAMPLE = [
    "password", "123456", "password123", "admin", "letmein", "qwerty",
    "abc123", "monkey", "1234567890", "superman", "batman", "iloveyou",
    "sunshine", "princess", "dragon", "master", "shadow", "welcome",
    "login", "hello", "football", "baseball", "michael", "charlie",
]

# ── Threat levels ─────────────────────────────────────────────────────────────
THREAT_LEVELS = {
    "SAFE": {"color": "#22c55e", "icon": "✅"},
    "LOW": {"color": "#84cc16", "icon": "⚠️"},
    "MEDIUM": {"color": "#f59e0b", "icon": "🔶"},
    "HIGH": {"color": "#ef4444", "icon": "🚨"},
    "CRITICAL": {"color": "#dc2626", "icon": "💀"},
}

# ── Suspicious file extensions ────────────────────────────────────────────────
DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".pif", ".scr", ".vbs", ".js",
    ".jar", ".ps1", ".msi", ".dll", ".sys", ".reg", ".hta", ".wsf",
    ".lnk", ".inf", ".msc", ".cpl", ".gadget", ".application",
}

SUSPICIOUS_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".pdf", ".rtf", ".odt",
}
