# CyberShield AI — Cybersecurity Toolkit

A Python-based cybersecurity toolkit built with Streamlit, featuring 10 security analysis modules.

## Features

| Module | Description |
|---|---|
| Dashboard | Scan history, activity overview, and statistics |
| Phishing Detector | URL analysis with machine learning |
| Password Analyzer | Strength scoring and security checks |
| Malware Scanner | File hash analysis, entropy, magic bytes, VirusTotal integration |
| Network Scanner | Domain/IP reputation and WHOIS lookups |
| Email Analyzer | Header and content analysis |
| QR Detector | QR code URL extraction and scanning |
| AI Assistant | Cybersecurity Q&A chatbot |
| Awareness Center | Cybersecurity education and tips |
| Report Generator | PDF security reports |

---

## Local Setup

### Requirements

- Python 3.11 or higher
- pip

### Step 1 — Install system dependency for QR scanning

**macOS:**
```bash
brew install zbar
```

**Ubuntu / Debian:**
```bash
sudo apt-get install libzbar0
```

**Windows:**
Download and install ZBar from https://zbar.sourceforge.net/

### Step 2 — Install Python packages

```bash
cd cybershield
pip install -r requirements.txt
```

### Step 3 — Run the app

```bash
streamlit run app.py
```

The terminal will show `http://0.0.0.0:5000` — **ignore that URL**.
Open your browser and go to: **http://localhost:5000**

> `0.0.0.0` just means "listen on all interfaces" — it is not a valid address to visit.
> Always use `http://localhost:5000` or `http://127.0.0.1:5000`.

---

## Optional API Keys

Create a `.env` file in the `cybershield/` folder (or set environment variables) to enable extra features:

```env
# Free AI responses (get key at console.groq.com)
GROQ_API_KEY=your_groq_key_here

# VirusTotal malware scanning (get free key at virustotal.com)
VIRUSTOTAL_API_KEY=your_virustotal_key_here

# OpenAI (paid, optional fallback)
OPENAI_API_KEY=your_openai_key_here
```

To load a `.env` file, install `python-dotenv`:
```bash
pip install python-dotenv
```

Then add this to the top of `app.py`:
```python
from dotenv import load_dotenv
load_dotenv()
```

Without any API keys the app works fully in offline mode using the built-in knowledge base and local analysis engines.

---

## Project Structure

```
cybershield/
├── app.py                  # Main entry point
├── config.py               # Settings and API keys
├── requirements.txt        # Python dependencies
├── modules/
│   ├── dashboard.py
│   ├── phishing_detector.py
│   ├── password_checker.py
│   ├── malware_scanner.py
│   ├── network_scanner.py
│   ├── email_analyzer.py
│   ├── qr_detector.py
│   ├── chatbot.py
│   ├── awareness.py
│   └── report_generator.py
├── utils/
│   ├── db.py               # SQLite helpers
│   └── helpers.py          # Utility functions
└── .streamlit/
    └── config.toml         # Streamlit server config
```

## Tech Stack

- **Python 3.11**
- **Streamlit** — web UI framework
- **SQLite** — local database (auto-created on first run)
- **scikit-learn** — machine learning for phishing detection
- **plotly** — interactive charts
- **pandas / numpy** — data processing
- **reportlab** — PDF generation
- **bcrypt** — password hashing
- **dnspython** — DNS lookups
- **tldextract** — URL parsing
- **pyzbar + Pillow** — QR code decoding
