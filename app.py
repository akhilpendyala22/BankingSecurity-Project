"""
Banking Login Fraud Detection System
Project 1 - Cybersecurity Research Internship
"""

from flask import Flask, request, jsonify, render_template, session, redirect, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import sqlite3
import hashlib
import hmac
import os
import time
import json
import re
from datetime import datetime, timedelta
from functools import wraps

app = Flask(__name__)
app.secret_key = os.urandom(32)

# ─────────────────────────────────────────────
# Rate Limiter (security improvement)
# ─────────────────────────────────────────────
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

DB_PATH = "banking.db"

# ─────────────────────────────────────────────
# Database Setup
# ─────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            locked BOOLEAN DEFAULT 0,
            failed_attempts INTEGER DEFAULT 0
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            ip_address TEXT,
            user_agent TEXT,
            timestamp TEXT,
            success BOOLEAN,
            failure_reason TEXT,
            risk_score INTEGER DEFAULT 0,
            flagged BOOLEAN DEFAULT 0,
            flag_reason TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            ip TEXT PRIMARY KEY,
            blocked_at TEXT,
            reason TEXT
        )
    """)

    # Seed demo users
    demo_users = [
        ("alice", "SecurePass123!", "alice@bank.com"),
        ("bob",   "BobPass456!",   "bob@bank.com"),
        ("admin", "AdminPass789!", "admin@bank.com"),
    ]
    for username, password, email in demo_users:
        pw_hash = hash_password(password)
        try:
            c.execute(
                "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
                (username, pw_hash, email)
            )
        except sqlite3.IntegrityError:
            pass  # already exists

    conn.commit()
    conn.close()


def hash_password(password: str) -> str:
    """PBKDF2-HMAC-SHA256 with random salt."""
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 260_000)
    return salt.hex() + ":" + dk.hex()


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, dk_hex = stored_hash.split(":")
        salt = bytes.fromhex(salt_hex)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 260_000)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ─────────────────────────────────────────────
# Fraud Detection Engine
# ─────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD = 5    # failed attempts within window


