"""
Banking Login Fraud Detection System
=====================================
A self-hosted security research project demonstrating:
- Brute force detection
- Credential stuffing detection
- Behavioral anomaly detection
- Security hardening techniques

ETHICAL NOTICE: This is for localhost/lab use only.
Do NOT deploy to production or test against real systems.
"""

import os
import re
import time
import json
import hashlib
import secrets
import sqlite3
import logging
import ipaddress
from datetime import datetime, timedelta
from functools import wraps
from collections import defaultdict

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify, g
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import bcrypt

# ─────────────────────────────────────────────
# App Setup
# ─────────────────────────────────────────────

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)

app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    DB_PATH=os.path.join(BASE_DIR, "bank.db"),
    LOG_PATH=os.path.join(BASE_DIR, "logs", "login_events.log"),
)

# ─────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────

os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(app.config["LOG_PATH"]),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("fraud_detector")

# ─────────────────────────────────────────────
# Rate Limiting
# ─────────────────────────────────────────────

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)

# ─────────────────────────────────────────────
# In-Memory Fraud Tracking
# ─────────────────────────────────────────────

# Tracks failed attempts per IP: { ip: [timestamp, ...] }
ip_fail_tracker = defaultdict(list)

# Tracks failed attempts per username: { username: [timestamp, ...] }
user_fail_tracker = defaultdict(list)

# Known compromised credentials (simulated breach data)
LEAKED_CREDENTIAL_HASHES = {
    hashlib.sha256("password123".encode()).hexdigest(),
    hashlib.sha256("123456".encode()).hexdigest(),
    hashlib.sha256("letmein".encode()).hexdigest(),
    hashlib.sha256("admin".encode()).hexdigest(),
    hashlib.sha256("qwerty".encode()).hexdigest(),
    hashlib.sha256("welcome1".encode()).hexdigest(),
}

# Suspicious user-agents (bot patterns)
SUSPICIOUS_AGENTS = [
    "python-requests", "curl", "wget", "scrapy",
    "go-http-client", "libwww-perl", "java/",
]

BRUTE_FORCE_THRESHOLD = 5      # failed attempts before lockout
BRUTE_FORCE_WINDOW    = 300    # seconds (5 minutes)
STUFFING_THRESHOLD    = 10     # rapid multi-user failures from same IP
LOCKOUT_DURATION      = 600    # seconds (10 minutes)

# Active lockouts: { ip: unlock_timestamp }
ip_lockouts = {}

# ─────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(
            app.config["DB_PATH"],
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(app.config["DB_PATH"])
    cursor = db.cursor()

    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT UNIQUE NOT NULL,
            password    TEXT NOT NULL,
            email       TEXT UNIQUE NOT NULL,
            created_at  TEXT NOT NULL,
            last_login  TEXT,
            is_locked   INTEGER DEFAULT 0,
            role        TEXT DEFAULT 'customer'
        );

        CREATE TABLE IF NOT EXISTS login_events (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp       TEXT NOT NULL,
            username        TEXT NOT NULL,
            ip_address      TEXT NOT NULL,
            user_agent      TEXT,
            success         INTEGER NOT NULL,
            failure_reason  TEXT,
            risk_score      INTEGER DEFAULT 0,
            flags           TEXT
        );

        CREATE TABLE IF NOT EXISTS fraud_alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            alert_type  TEXT NOT NULL,
            ip_address  TEXT NOT NULL,
            username    TEXT,
            details     TEXT,
            severity    TEXT NOT NULL
        );
    """)

    # Seed demo accounts with bcrypt-hashed passwords
    demo_users = [
        ("alice", "SecurePass!99",  "alice@bank-lab.local",  "customer"),
        ("bob",   "Tr0ub4dor&3",    "bob@bank-lab.local",    "customer"),
        ("admin", "Adm1n$ecure!",   "admin@bank-lab.local",  "admin"),
    ]
    for username, password, email, role in demo_users:
        pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
        cursor.execute("""
            INSERT OR IGNORE INTO users (username, password, email, created_at, role)
            VALUES (?, ?, ?, ?, ?)
        """, (username, pw_hash, email, datetime.utcnow().isoformat(), role))

    db.commit()
    db.close()
    logger.info("Database initialised with demo accounts.")

# ─────────────────────────────────────────────
# Fraud Detection Logic
# ─────────────────────────────────────────────

def purge_old_events(tracker: dict, window: int):
    """Remove timestamps older than `window` seconds from all tracker entries."""
    cutoff = time.time() - window
    for key in list(tracker.keys()):
        tracker[key] = [t for t in tracker[key] if t > cutoff]
        if not tracker[key]:
            del tracker[key]


def is_ip_locked(ip: str) -> bool:
    if ip in ip_lockouts:
        if time.time() < ip_lockouts[ip]:
            return True
        else:
            del ip_lockouts[ip]
    return False


def lock_ip(ip: str):
    ip_lockouts[ip] = time.time() + LOCKOUT_DURATION
    logger.warning(f"[LOCKOUT] IP locked: {ip} for {LOCKOUT_DURATION}s")
    create_fraud_alert(
        alert_type="IP_LOCKOUT",
        ip=ip,
        username=None,
        details=f"Locked after exceeding brute-force threshold.",
        severity="HIGH",
    )


def compute_risk_score(ip: str, username: str, user_agent: str, success: bool) -> tuple[int, list[str]]:
    """
    Calculate a 0–100 risk score and return list of triggered flags.
    Higher = more suspicious.
    """
    score = 0
    flags = []

    purge_old_events(ip_fail_tracker, BRUTE_FORCE_WINDOW)
    purge_old_events(user_fail_tracker, BRUTE_FORCE_WINDOW)

    # --- Brute force: many failures from same IP ---
    ip_fails = len(ip_fail_tracker.get(ip, []))
    if ip_fails >= 3:
        score += min(ip_fails * 10, 40)
        flags.append(f"IP_BRUTE_FORCE:{ip_fails}_fails")

    # --- Targeted attack: many failures on same account ---
    user_fails = len(user_fail_tracker.get(username, []))
    if user_fails >= 3:
        score += min(user_fails * 8, 30)
        flags.append(f"USER_TARGETED:{user_fails}_fails")

    # --- Credential stuffing: many *different* users failing from same IP ---
    distinct_users_per_ip = len({
        evt for key, evts in user_fail_tracker.items()
        for evt in evts
    })
    if ip_fails >= STUFFING_THRESHOLD:
        score += 25
        flags.append("CREDENTIAL_STUFFING")

    # --- Suspicious user-agent ---
    ua_lower = (user_agent or "").lower()
    if any(sig in ua_lower for sig in SUSPICIOUS_AGENTS):
        score += 20
        flags.append(f"SUSPICIOUS_AGENT:{user_agent[:40]}")

    # --- No user-agent at all ---
    if not user_agent or len(user_agent) < 10:
        score += 10
        flags.append("MISSING_UA")

    return min(score, 100), flags


def is_password_leaked(plain_password: str) -> bool:
    pw_hash = hashlib.sha256(plain_password.encode()).hexdigest()
    return pw_hash in LEAKED_CREDENTIAL_HASHES


def log_login_event(
    username: str,
    ip: str,
    user_agent: str,
    success: bool,
    failure_reason: str = None,
    risk_score: int = 0,
    flags: list = None,
):
    db = get_db()
    db.execute("""
        INSERT INTO login_events
            (timestamp, username, ip_address, user_agent, success, failure_reason, risk_score, flags)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.utcnow().isoformat(),
        username, ip, user_agent,
        1 if success else 0,
        failure_reason,
        risk_score,
        json.dumps(flags or []),
    ))
    db.commit()


def create_fraud_alert(alert_type, ip, username, details, severity):
    db = get_db()
    db.execute("""
        INSERT INTO fraud_alerts (timestamp, alert_type, ip_address, username, details, severity)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        datetime.utcnow().isoformat(),
        alert_type, ip, username, details, severity,
    ))
    db.commit()
    logger.warning(f"[ALERT:{severity}] {alert_type} | IP={ip} | User={username} | {details}")

# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def sanitize_username(raw: str) -> str:
    """Allow only alphanumeric + underscore, max 32 chars."""
    return re.sub(r"[^a-zA-Z0-9_]", "", raw)[:32]


def get_client_ip() -> str:
    # In a real deployment behind a proxy you'd check X-Forwarded-For carefully.
    # For the lab we just use the direct address.
    return request.remote_addr or "unknown"


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Access denied.", "danger")
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return wrapper

# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("20 per minute")
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method != "POST":
        return render_template("login.html")

    raw_username = request.form.get("username", "")
    raw_password = request.form.get("password", "")
    ip          = get_client_ip()
    user_agent  = request.headers.get("User-Agent", "")

    username = sanitize_username(raw_username)

    # ── 1. IP lockout check ──────────────────────
    if is_ip_locked(ip):
        remaining = int(ip_lockouts[ip] - time.time())
        flash(f"Too many failed attempts. Try again in {remaining} seconds.", "danger")
        log_login_event(username, ip, user_agent, False, "IP_LOCKED", risk_score=100)
        return render_template("login.html", locked=True), 429

    # ── 2. Basic input validation ────────────────
    if not username or not raw_password:
        flash("Username and password are required.", "warning")
        return render_template("login.html"), 400

    if len(raw_password) > 128:
        flash("Invalid credentials.", "danger")
        return render_template("login.html"), 400

    # ── 3. Lookup user ───────────────────────────
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()

    # ── 4. Verify password (constant-time) ───────
    success = False
    failure_reason = None

    if user is None:
        # Still run bcrypt to prevent username enumeration via timing
        bcrypt.checkpw(raw_password.encode(), bcrypt.hashpw(b"dummy", bcrypt.gensalt()))
        failure_reason = "USER_NOT_FOUND"

    elif user["is_locked"]:
        failure_reason = "ACCOUNT_LOCKED"
        flash("Your account has been locked. Contact support.", "danger")

    elif not bcrypt.checkpw(raw_password.encode(), user["password"].encode()):
        failure_reason = "BAD_PASSWORD"

    else:
        success = True

    # ── 5. Risk scoring ──────────────────────────
    risk_score, flags = compute_risk_score(ip, username, user_agent, success)

    # ── 6. Track failure or clear on success ─────
    if not success:
        ip_fail_tracker[ip].append(time.time())
        user_fail_tracker[username].append(time.time())

        # Lockout IP if threshold exceeded
        if len(ip_fail_tracker[ip]) >= BRUTE_FORCE_THRESHOLD:
            lock_ip(ip)

        # High-risk alert
        if risk_score >= 60:
            create_fraud_alert(
                alert_type="HIGH_RISK_LOGIN",
                ip=ip,
                username=username,
                details=f"Score={risk_score}, Flags={flags}",
                severity="HIGH" if risk_score >= 80 else "MEDIUM",
            )

        log_login_event(username, ip, user_agent, False, failure_reason, risk_score, flags)

        # Generic error to avoid user enumeration
        flash("Invalid username or password.", "danger")
        return render_template("login.html", risk_score=risk_score), 401

    # ── 7. Successful login ──────────────────────
    # Clear failure counters for this user/IP
    ip_fail_tracker.pop(ip, None)
    user_fail_tracker.pop(username, None)

    log_login_event(username, ip, user_agent, True, risk_score=risk_score, flags=flags)

    db.execute(
        "UPDATE users SET last_login = ? WHERE id = ?",
        (datetime.utcnow().isoformat(), user["id"]),
    )
    db.commit()

    session.permanent = True
    session["user_id"]  = user["id"]
    session["username"] = user["username"]
    session["role"]     = user["role"]

    # Warn on leaked password (post-auth so we only show to real users)
    if is_password_leaked(raw_password):
        flash(
            "⚠ Your password appears in known data breach lists. "
            "Please change it immediately.",
            "warning",
        )
        create_fraud_alert(
            alert_type="LEAKED_PASSWORD",
            ip=ip,
            username=username,
            details="Password matched breach database on successful login.",
            severity="MEDIUM",
        )

    logger.info(f"[LOGIN SUCCESS] user={username} ip={ip} risk={risk_score}")
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    recent_events = db.execute(
        "SELECT * FROM login_events WHERE username = ? ORDER BY timestamp DESC LIMIT 10",
        (session["username"],),
    ).fetchall()
    return render_template("dashboard.html", events=recent_events)


@app.route("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ─────────────────────────────────────────────
# Admin Panel
# ─────────────────────────────────────────────

@app.route("/admin")
@login_required
@admin_required
def admin_panel():
    db = get_db()
    alerts = db.execute(
        "SELECT * FROM fraud_alerts ORDER BY timestamp DESC LIMIT 50"
    ).fetchall()
    events = db.execute(
        "SELECT * FROM login_events ORDER BY timestamp DESC LIMIT 100"
    ).fetchall()
    stats = db.execute("""
        SELECT
            COUNT(*) as total,
            SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) as failures,
            SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) as successes,
            AVG(risk_score) as avg_risk
        FROM login_events
        WHERE timestamp >= datetime('now', '-24 hours')
    """).fetchone()
    return render_template("admin.html", alerts=alerts, events=events, stats=stats)


@app.route("/api/stats")
@login_required
@admin_required
def api_stats():
    db = get_db()
    hourly = db.execute("""
        SELECT
            strftime('%Y-%m-%dT%H:00:00', timestamp) as hour,
            SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) as failures,
            SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) as successes
        FROM login_events
        WHERE timestamp >= datetime('now', '-24 hours')
        GROUP BY hour
        ORDER BY hour
    """).fetchall()
    return jsonify([dict(row) for row in hourly])


@app.route("/api/alerts")
@login_required
@admin_required
def api_alerts():
    db = get_db()
    alerts = db.execute(
        "SELECT * FROM fraud_alerts ORDER BY timestamp DESC LIMIT 20"
    ).fetchall()
    return jsonify([dict(a) for a in alerts])


# ─────────────────────────────────────────────
# Security Headers Middleware
# ─────────────────────────────────────────────

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]          = "DENY"
    response.headers["X-XSS-Protection"]         = "1; mode=block"
    response.headers["Referrer-Policy"]           = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"]        = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"]  = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "font-src 'self' https://cdn.jsdelivr.net;"
    )
    return response


# ─────────────────────────────────────────────
# Error Pages
# ─────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page not found."), 404

@app.errorhandler(429)
def too_many_requests(e):
    return render_template("error.html", code=429, message="Too many requests. Slow down."), 429

@app.errorhandler(500)
def server_error(e):
    logger.error(f"Internal server error: {e}")
    return render_template("error.html", code=500, message="Internal server error."), 500


# ─────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,  # Never True in a demo you share
    )
