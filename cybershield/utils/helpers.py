"""
helpers.py - Shared utility functions
Used across the different scanner and analyzer modules.
"""

import re
import math
import hashlib
import socket
import struct
import time
from datetime import datetime


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    entropy = -sum((c / length) * math.log2(c / length) for c in freq.values())
    return round(entropy, 4)


def get_threat_color(level: str) -> str:
    """Return hex color for a threat level string."""
    colors = {
        "SAFE": "#22c55e",
        "LOW": "#84cc16",
        "MEDIUM": "#f59e0b",
        "HIGH": "#ef4444",
        "CRITICAL": "#dc2626",
    }
    return colors.get(level.upper(), "#94a3b8")


def score_to_threat_level(score: float) -> str:
    """Convert a 0-100 threat score to a level label."""
    if score < 15:
        return "SAFE"
    elif score < 35:
        return "LOW"
    elif score < 60:
        return "MEDIUM"
    elif score < 80:
        return "HIGH"
    return "CRITICAL"


def hash_file_bytes(data: bytes) -> dict:
    """Return MD5 and SHA-256 hashes of raw bytes."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
    }


def is_valid_url(url: str) -> bool:
    """Basic URL validation."""
    pattern = re.compile(
        r'^(https?://)?(www\.)?'
        r'[-a-zA-Z0-9@:%._+~#=]{1,256}'
        r'\.[a-zA-Z0-9()]{1,6}'
        r'\b([-a-zA-Z0-9()@:%_+.~#?&/=]*)$'
    )
    return bool(pattern.match(url))


def is_valid_ip(ip: str) -> bool:
    """Validate an IPv4 address."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def extract_domain(url: str) -> str:
    """Extract domain from URL."""
    url = re.sub(r'^https?://', '', url)
    url = re.sub(r'^www\.', '', url)
    return url.split('/')[0].split('?')[0].split(':')[0]


def format_size(size_bytes: int) -> str:
    """Format bytes into human-readable size."""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes //= 1024
    return f"{size_bytes:.1f} TB"


def format_timestamp(iso_str: str) -> str:
    """Format ISO timestamp to readable string."""
    try:
        dt = datetime.fromisoformat(iso_str)
        return dt.strftime("%b %d, %Y %H:%M")
    except Exception:
        return iso_str


def scan_port(host: str, port: int, timeout: float = 0.5) -> bool:
    """Check if a TCP port is open on a host."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def get_local_ip() -> str:
    """Get the local machine's IP address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_network_prefix(ip: str) -> str:
    """Return the /24 network prefix for an IP."""
    parts = ip.split(".")
    return ".".join(parts[:3]) + "."


def sanitize_input(text: str, max_len: int = 2000) -> str:
    """Strip and truncate user input."""
    return str(text).strip()[:max_len]


COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}
