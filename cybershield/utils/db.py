"""
db.py - Database helper functions
Handles SQLite setup, user records, scan history, and activity logging.
"""

import sqlite3
import hashlib
import os
from datetime import datetime
from config import DB_PATH


def get_connection():
    """Return a database connection, creating the DB if needed."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize all database tables."""
    conn = get_connection()
    cur = conn.cursor()

    # Users table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_login TEXT,
            scan_count INTEGER DEFAULT 0,
            threat_score REAL DEFAULT 0.0
        )
    """)

    # Scan history table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            scan_type TEXT NOT NULL,
            target TEXT NOT NULL,
            result TEXT NOT NULL,
            threat_level TEXT NOT NULL,
            score REAL NOT NULL,
            timestamp TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Activity logs table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            ip_address TEXT,
            timestamp TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def hash_password(password: str) -> str:
    """Hash a password using SHA-256 with a salt."""
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    """Verify a password against its hash."""
    import bcrypt
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except Exception:
        return False


def create_user(username: str, email: str, password: str) -> dict:
    """Create a new user. Returns dict with success status."""
    conn = get_connection()
    cur = conn.cursor()
    try:
        pw_hash = hash_password(password)
        now = datetime.now().isoformat()
        cur.execute(
            "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (username.strip(), email.strip().lower(), pw_hash, now)
        )
        conn.commit()
        return {"success": True, "message": "Account created successfully."}
    except sqlite3.IntegrityError as e:
        if "username" in str(e):
            return {"success": False, "message": "Username already taken."}
        return {"success": False, "message": "Email already registered."}
    finally:
        conn.close()


def login_user(username: str, password: str) -> dict:
    """Authenticate a user. Returns user dict on success."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username.strip(),))
    row = cur.fetchone()
    if not row:
        conn.close()
        return {"success": False, "message": "Invalid username or password."}
    if not verify_password(password, row["password_hash"]):
        conn.close()
        return {"success": False, "message": "Invalid username or password."}
    now = datetime.now().isoformat()
    cur.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, row["id"]))
    conn.commit()
    user = dict(row)
    conn.close()
    return {"success": True, "user": user}


def add_scan(user_id: int, scan_type: str, target: str, result: str,
             threat_level: str, score: float):
    """Record a scan in the history table."""
    conn = get_connection()
    cur = conn.cursor()
    now = datetime.now().isoformat()
    cur.execute(
        "INSERT INTO scan_history (user_id, scan_type, target, result, threat_level, score, timestamp) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, scan_type, target[:500], result[:1000], threat_level, score, now)
    )
    cur.execute("UPDATE users SET scan_count = scan_count + 1 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()


def get_scan_history(user_id: int, limit: int = 50) -> list:
    """Get recent scan history for a user."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM scan_history WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
        (user_id, limit)
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_user_stats(user_id: int) -> dict:
    """Get aggregate stats for a user's dashboard."""
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) as total FROM scan_history WHERE user_id = ?", (user_id,))
    total = cur.fetchone()["total"]

    cur.execute(
        "SELECT scan_type, COUNT(*) as cnt FROM scan_history WHERE user_id = ? GROUP BY scan_type",
        (user_id,)
    )
    by_type = {r["scan_type"]: r["cnt"] for r in cur.fetchall()}

    cur.execute(
        "SELECT threat_level, COUNT(*) as cnt FROM scan_history WHERE user_id = ? GROUP BY threat_level",
        (user_id,)
    )
    by_threat = {r["threat_level"]: r["cnt"] for r in cur.fetchall()}

    cur.execute(
        "SELECT AVG(score) as avg_score FROM scan_history WHERE user_id = ?",
        (user_id,)
    )
    avg_score_row = cur.fetchone()
    avg_score = avg_score_row["avg_score"] or 0.0

    conn.close()
    return {
        "total_scans": total,
        "by_type": by_type,
        "by_threat": by_threat,
        "avg_threat_score": round(avg_score, 1),
    }


def log_activity(user_id: int | None, action: str, details: str = ""):
    """Log a user activity event."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO activity_logs (user_id, action, details, timestamp) VALUES (?, ?, ?, ?)",
        (user_id, action, details, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()


def get_recent_activity(user_id: int, limit: int = 20) -> list:
    """Get recent activity log entries for a user."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM activity_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
        (user_id, limit)
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows
