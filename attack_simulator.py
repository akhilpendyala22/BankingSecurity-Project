"""
attack_simulator.py
====================
Simulates common login attacks against the local banking portal.
Run ONLY against localhost (127.0.0.1:5000).

Usage:
    python attack_simulator.py --attack brute_force
    python attack_simulator.py --attack credential_stuffing
    python attack_simulator.py --attack all
"""

import argparse
import time
import random
import requests
import json
from datetime import datetime

BASE_URL = "http://127.0.0.1:5000"
LOGIN_URL = f"{BASE_URL}/login"

# ─────────────────────────────────────────────
# Sample Data
# ─────────────────────────────────────────────

# Common passwords used in brute force / stuffing attacks
COMMON_PASSWORDS = [
    "password", "123456", "password123", "admin",
    "letmein", "qwerty", "welcome1", "abc123",
    "iloveyou", "monkey", "dragon", "master",
    "sunshine", "shadow", "football", "baseball",
    "hunter2", "trustno1", "batman", "superman",
]

# Fake leaked credentials (username:password pairs from "data breaches")
LEAKED_CREDENTIALS = [
    ("john_doe",   "password123"),
    ("jane_smith", "qwerty"),
    ("mike_jones", "letmein"),
    ("sarah_k",    "123456"),
    ("alice",      "SecurePass!99"),   # valid account - tests stuffing detection
    ("bob",        "password"),        # valid username, wrong password
    ("tom_white",  "abc123"),
    ("admin",      "admin"),
    ("user1",      "password"),
    ("test_user",  "test123"),
]

# Bot user-agents
BOT_AGENTS = [
    "python-requests/2.31.0",
    "curl/7.88.1",
    "Go-http-client/1.1",
    "libwww-perl/6.15",
    "Java/17.0.1",
]

# Realistic browser user-agents
REAL_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
]

results_log = []


def log_result(attack_type, username, password, status_code, detected):
    entry = {
        "timestamp":   datetime.utcnow().isoformat(),
        "attack_type": attack_type,
        "username":    username,
        "password":    password[:3] + "***",
        "status_code": status_code,
        "detected":    detected,
    }
    results_log.append(entry)
    icon = "🚨" if detected else "⚠️"
    print(f"  {icon}  [{status_code}] {attack_type} | {username} | detected={detected}")


def make_request(username, password, user_agent=None, delay=0.3):
    """Send a login POST, return (status_code, was_blocked)."""
    headers = {"User-Agent": user_agent or random.choice(BOT_AGENTS)}
    try:
        resp = requests.post(
            LOGIN_URL,
            data={"username": username, "password": password},
            headers=headers,
            allow_redirects=False,
            timeout=5,
        )
        blocked = resp.status_code in (429, 403)
        time.sleep(delay)
        return resp.status_code, blocked
    except requests.exceptions.ConnectionError:
        print("  ✗  Could not connect. Is the server running? (python app/main.py)")
        return 0, False


# ─────────────────────────────────────────────
# Attack 1: Brute Force (single target account)
# ─────────────────────────────────────────────

def attack_brute_force(target="alice", attempts=15):
    print(f"\n{'='*55}")
    print(f"  ATTACK: Brute Force")
    print(f"  Target: {target}  |  Attempts: {attempts}")
    print(f"{'='*55}")

    detected_count = 0
    for i, password in enumerate(COMMON_PASSWORDS[:attempts], 1):
        code, blocked = make_request(target, password, delay=0.1)
        detected = blocked or code == 429
        if detected:
            detected_count += 1
        log_result("BRUTE_FORCE", target, password, code, detected)
        if blocked:
            print(f"  ✅ Server started blocking at attempt #{i}")
            break

    print(f"\n  Summary: {detected_count}/{min(i, attempts)} attempts detected/blocked")


# ─────────────────────────────────────────────
# Attack 2: Credential Stuffing (multiple accounts)
# ─────────────────────────────────────────────

def attack_credential_stuffing():
    print(f"\n{'='*55}")
    print(f"  ATTACK: Credential Stuffing")
    print(f"  Using {len(LEAKED_CREDENTIALS)} leaked credential pairs")
    print(f"{'='*55}")

    detected_count = 0
    for username, password in LEAKED_CREDENTIALS:
        code, blocked = make_request(username, password, delay=0.15)
        detected = blocked or code == 429
        if detected:
            detected_count += 1
        log_result("CREDENTIAL_STUFFING", username, password, code, detected)

    print(f"\n  Summary: {detected_count}/{len(LEAKED_CREDENTIALS)} attempts detected/blocked")


# ─────────────────────────────────────────────
# Attack 3: Slow & Low (evading rate limits)
# ─────────────────────────────────────────────

def attack_slow_and_low(target="bob", attempts=8):
    print(f"\n{'='*55}")
    print(f"  ATTACK: Slow-and-Low (evading rate limits)")
    print(f"  Target: {target}  |  Delay: 2s per attempt")
    print(f"{'='*55}")

    detected_count = 0
    for i, password in enumerate(COMMON_PASSWORDS[:attempts], 1):
        # Use realistic user-agent to blend in
        ua = random.choice(REAL_AGENTS)
        code, blocked = make_request(target, password, user_agent=ua, delay=2.0)
        detected = blocked or code == 429
        if detected:
            detected_count += 1
        log_result("SLOW_AND_LOW", target, password, code, detected)

    print(f"\n  Summary: {detected_count}/{attempts} attempts detected/blocked")


# ─────────────────────────────────────────────
# Attack 4: Bot Fingerprinting Test
# ─────────────────────────────────────────────

def attack_bot_fingerprint():
    print(f"\n{'='*55}")
    print(f"  ATTACK: Bot Fingerprinting (suspicious user-agents)")
    print(f"{'='*55}")

    detected_count = 0
    for agent in BOT_AGENTS:
        code, blocked = make_request("alice", "wrong_pass", user_agent=agent, delay=0.5)
        detected = code != 200
        if detected:
            detected_count += 1
        log_result("BOT_FINGERPRINT", "alice", "wrong_pass", code, detected)
        print(f"    Agent: {agent[:45]:<45}  HTTP {code}")

    print(f"\n  Summary: {detected_count}/{len(BOT_AGENTS)} bot requests flagged")


# ─────────────────────────────────────────────
# Save Results
# ─────────────────────────────────────────────

def save_results():
    path = "logs/attack_simulation_results.json"
    with open(path, "w") as f:
        json.dump(results_log, f, indent=2)
    print(f"\n📄 Results saved to {path}")

    total = len(results_log)
    detected = sum(1 for r in results_log if r["detected"])
    detection_rate = (detected / total * 100) if total else 0
    print(f"📊 Overall detection rate: {detected}/{total} ({detection_rate:.1f}%)")


# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Banking Portal Attack Simulator (localhost only)")
    parser.add_argument(
        "--attack",
        choices=["brute_force", "credential_stuffing", "slow_and_low", "bot_fingerprint", "all"],
        default="all",
        help="Attack type to simulate",
    )
    args = parser.parse_args()

    print("\n" + "="*55)
    print("  Banking Login Fraud Detection — Attack Simulator")
    print("  Target: http://127.0.0.1:5000  (localhost only)")
    print("="*55)

    if args.attack in ("brute_force", "all"):
        attack_brute_force()

    if args.attack in ("credential_stuffing", "all"):
        attack_credential_stuffing()

    if args.attack in ("slow_and_low", "all"):
        attack_slow_and_low()

    if args.attack in ("bot_fingerprint", "all"):
        attack_bot_fingerprint()

    save_results()


if __name__ == "__main__":
    main()
