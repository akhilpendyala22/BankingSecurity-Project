# Banking Login Fraud Detection System

A self-hosted cybersecurity research project simulating brute force, credential stuffing,
and bot detection on a banking login portal.

> **Ethical Notice:** Run this on localhost only. Never against real systems.

---

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Start the server
python app/main.py

# 3. Open in browser
#    http://127.0.0.1:5000

# 4. Log in with demo accounts
#    alice / SecurePass!99
#    bob   / Tr0ub4dor&3
#    admin / Adm1n$ecure!  (→ admin panel at /admin)
```

---

## Run Attack Simulations

```bash
# Brute force only
python attack_simulator.py --attack brute_force

# Credential stuffing only
python attack_simulator.py --attack credential_stuffing

# Slow-and-low evasion
python attack_simulator.py --attack slow_and_low

# Bot fingerprinting
python attack_simulator.py --attack bot_fingerprint

# All attacks
python attack_simulator.py --attack all
```

Results are saved to `logs/attack_simulation_results.json`.

---

## Project Structure

```
banking-fraud-detection/
├── app/
│   ├── __init__.py
│   └── main.py              # Flask app + fraud detection engine
├── templates/
│   ├── login.html
│   ├── dashboard.html
│   ├── admin.html
│   └── error.html
├── static/css/
│   └── style.css
├── logs/                    # Auto-created; login events + attack results
├── reports/
│   └── security_report.md  # Full security research write-up
├── attack_simulator.py      # Attack simulation scripts
├── requirements.txt
└── README.md
```

---

## What the System Detects

| Attack | Detection Method | Response |
|---|---|---|
| Brute Force | Per-IP failure counter (sliding 5-min window) | IP lockout (10 min) after 5 failures |
| Credential Stuffing | Cross-account IP failures + breach password DB | Alert + in-session warning |
| Bot Traffic | User-agent fingerprinting | Risk score elevation + flag |
| Slow-and-Low | Sliding-window counter (not pure rate-based) | Gradual risk score accumulation |
| Leaked Passwords | SHA-256 against known-bad hash set | MEDIUM alert on successful login |

---

## Admin Dashboard

Login as `admin` then visit `/admin` for:
- 24-hour login stats
- Live fraud alerts table
- Hourly failure/success bar chart (auto-refreshes every 10 s)
- Full event log with risk scores and flags

---

## Resume Line (from the internship guide)

> Developed a banking fraud detection system capable of detecting brute force and
> credential stuffing attacks using behavioral analytics, risk scoring, and breach
> password validation, with a real-time admin dashboard.
