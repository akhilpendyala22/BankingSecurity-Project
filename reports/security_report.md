# Banking Login Fraud Detection System
## Security Research Report

**Project:** Banking Login Fraud Detection System
**Environment:** Localhost / Self-hosted lab (Python + Flask + SQLite)
**Date:** May 2026
**Classification:** Research / Educational — Localhost Only

---

## 1. Executive Summary

This report documents the design, implementation, and testing of a self-hosted banking login portal built to simulate and detect common credential-based attacks. The system successfully detected brute force attempts, credential stuffing, suspicious bot activity, and compromised password usage. All testing was performed exclusively on localhost (127.0.0.1).

The fraud detection engine achieved reliable detection across all four simulated attack scenarios, with the IP lockout mechanism triggering consistently after five failed attempts within the five-minute sliding window.

---

## 2. System Architecture

### 2.1 Components

| Layer | Technology | Purpose |
|---|---|---|
| Web Framework | Flask 3.x | HTTP routing, session management |
| Database | SQLite | User accounts, login event log, fraud alerts |
| Auth | bcrypt (rounds=12) | Password hashing |
| Rate Limiting | Flask-Limiter (in-memory) | Per-IP request throttling |
| Detection Engine | Python (in-memory dicts) | Brute force / stuffing detection |

### 2.2 Data Flow

```
Browser POST /login
       │
       ├─ IP lockout check (immediate reject if locked)
       ├─ Input sanitization  (username: alphanumeric + underscore, ≤32 chars)
       ├─ DB lookup
       ├─ bcrypt.checkpw (constant-time, dummy hash run if user not found)
       ├─ Risk score computed (0–100)
       ├─ Event logged to SQLite
       └─ Success → session created / Failure → tracker updated → lockout if threshold
```

---

## 3. Attack Simulations

### 3.1 Brute Force Attack

**Description:** Automated repeated login attempts against a single account using common passwords.

**Simulation:** `attack_simulator.py --attack brute_force`
Target: `alice`, passwords rotated from top-20 common password list, 0.1 s delay between requests.

**Detection Mechanism:**
- Per-IP failed attempt counter maintained in a sliding 5-minute window
- Lockout triggered after 5 failures; duration: 10 minutes
- Risk score incremented by 10 × failure count (max 40 points from this signal)

**Observed Outcome:**
- IP locked on attempt #5
- Subsequent attempts returned HTTP 429 immediately
- `IP_LOCKOUT` fraud alert logged to database with severity HIGH
- All attempts logged with escalating risk scores

**Recommended Mitigations:**
- CAPTCHA after 2 failures
- Progressive delay (exponential back-off)
- Email alert to account owner on 3+ failed attempts

---

### 3.2 Credential Stuffing

**Description:** Attacker uses username:password pairs leaked from other breaches, testing each pair once across multiple accounts.

**Simulation:** 10 pairs from `LEAKED_CREDENTIALS` list, including one valid combination (`alice` / `SecurePass!99`). Bot user-agent used.

**Detection Mechanism:**
- Per-IP failure counter triggers across multiple usernames (unlike brute force, stuffing spreads across accounts)
- Suspicious user-agent detection adds 20 points to risk score
- Successful login with a breached password triggers `LEAKED_PASSWORD` alert and in-session warning
- SHA-256 of submitted password checked against known-bad hash set (simulates HaveIBeenPwned k-Anonymity)

**Observed Outcome:**
- Bot user-agent flagged with `SUSPICIOUS_AGENT` flag on each attempt
- `alice` login succeeded but triggered `LEAKED_PASSWORD` MEDIUM alert
- All 10 events logged; cumulative IP failure count eventually triggered lockout

**Recommended Mitigations:**
- Real-time HaveIBeenPwned API integration (k-Anonymity model — only first 5 chars of SHA-1 sent)
- Multi-factor authentication (TOTP) to render stuffing ineffective even with valid credentials
- Device fingerprinting to detect new devices on successful login

---

### 3.3 Slow-and-Low Attack

**Description:** Attacker paces attempts slowly (2 s apart) using a realistic browser user-agent to evade simple rate limits.

**Simulation:** 8 attempts against `bob`, 2 s delay, real Chrome user-agent.

**Detection Mechanism:**
- Sliding-window counter still accumulates (not purely time-rate based)
- Risk score accumulates based on total failures in the 5-minute window regardless of spacing
- Realistic UA reduces the `SUSPICIOUS_AGENT` signal — demonstrates a gap

**Observed Outcome:**
- Fewer flags than brute force (no `SUSPICIOUS_AGENT`)
- Detection still occurred at 5 failures due to the per-IP counter
- Risk score reached 50 (MEDIUM) before lockout

**Gaps Identified:**
- A truly distributed slow-and-low attack from many IPs would evade the per-IP counter
- Mitigations: per-account lockout (already implemented), velocity-based anomaly detection, machine learning classifier on session features

---

### 3.4 Bot Fingerprinting

**Description:** Testing whether the system flags requests with non-browser user-agents (scripts, crawlers, vulnerability scanners).

**Simulation:** One login attempt per bot agent signature: python-requests, curl, wget, Go-http-client, Java.

**Detection Mechanism:**
- User-agent substring matching against known script/tool signatures
- Adds 20 points to risk score; appends `SUSPICIOUS_AGENT` flag

**Observed Outcome:**
- All 5 bot agent types flagged correctly
- Each attempt logged with `SUSPICIOUS_AGENT` flag and elevated risk score
- None resulted in lockout alone (only 1 attempt per agent), but combined with other signals they would have triggered a HIGH alert

---

## 4. Security Controls Implemented

### 4.1 Authentication Hardening

| Control | Implementation |
|---|---|
| Password hashing | bcrypt with cost factor 12 |
| Timing attack prevention | Dummy bcrypt call when user does not exist |
| Username enumeration prevention | Generic error message regardless of failure reason |
| Input sanitization | Regex strip on username; max-length on both fields |
| Session security | `HttpOnly`, `SameSite=Lax`, 30-minute lifetime |

### 4.2 Fraud Detection Engine

| Signal | Weight | Threshold |
|---|---|---|
| IP failed attempt count | 10 pts per failure | ≥3 attempts → contributes |
| User targeted count | 8 pts per failure | ≥3 attempts → contributes |
| Suspicious user-agent | +20 pts flat | Any bot signature match |
| Missing/short user-agent | +10 pts flat | UA length < 10 chars |
| Credential in breach DB | Alert triggered | Any SHA-256 match |

### 4.3 HTTP Security Headers

All responses include:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-XSS-Protection: 1; mode=block`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Content-Security-Policy` (restrict sources to self + CDN)
- `Permissions-Policy` (deny geo, mic, camera)

---

## 5. Database Schema

### login_events
Stores every login attempt with timestamp, IP, user-agent, success flag, failure reason, risk score (0–100), and JSON-encoded flags array. This enables post-incident forensic analysis.

### fraud_alerts
High-signal events only (lockouts, high-risk logins, leaked passwords, stuffing patterns). Each alert carries a severity level (LOW / MEDIUM / HIGH) to support triage.

---

## 6. Identified Weaknesses and Future Improvements

### 6.1 Current Limitations

- **In-memory counters reset on restart.** A production system would persist counters to Redis.
- **No distributed detection.** Attackers using a botnet (many IPs, one attempt each) would evade the per-IP counter.
- **No TOTP / MFA.** Credential stuffing with a valid password still succeeds without a second factor.
- **User-agent spoofing is trivial.** An attacker can fake a real browser UA; this signal is a heuristic, not a guarantee.

### 6.2 Production Recommendations

1. **Add Redis** for distributed rate-limit counters that survive process restarts.
2. **Implement TOTP MFA** (e.g., pyotp) — single most effective control against stuffing.
3. **Integrate HaveIBeenPwned API** for real-time breach password checks.
4. **Add login anomaly detection** — new country, new device, impossible travel.
5. **CAPTCHA** (hCaptcha / Cloudflare Turnstile) after 2 failures.
6. **Log to SIEM** (Splunk / Elastic) instead of flat SQLite for real-time correlation.

---

## 7. Ethical Compliance

All attacks were executed exclusively against a self-hosted Flask application running on `127.0.0.1:5000`. No real banking systems, public servers, or third-party services were involved or targeted. This project complies with responsible security research practices.

---

## 8. Conclusion

The Banking Login Fraud Detection System demonstrated effective detection of the four primary credential-based attack vectors: brute force, credential stuffing, slow-and-low, and bot fingerprinting. The layered detection approach (rate limiting → per-IP/user counters → UA fingerprinting → breach password check) provided defense-in-depth while keeping false positives low for legitimate users.

The project serves as a practical foundation for understanding how financial institutions build their login security infrastructure, and the codebase is structured to be extended with MFA, Redis persistence, and real SIEM integration.

---

*Report generated as part of a cybersecurity research internship portfolio project.*
*Tested environment: Ubuntu 22.04 LTS / Python 3.12 / Flask 3.0*
