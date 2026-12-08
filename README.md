# AccountShield FSM

**An FSM-Based Adaptive Account Takeover Detection and Response System**

AccountShield FSM is an academic prototype and interactive web simulator that models account security posture and takeover response using a **Deterministic Finite-State Machine (FSM)**. Instead of treating authentication as a binary pass/fail check, it tracks each account's evolving risk state across login attempts, device/location changes, MFA challenges, access restrictions, lockouts, and recovery workflows, while blocking unsafe transitions and recording every event in an audit log.

- **Course:** COSC 302 – Automata and Language Theory
- **Section:** BSCS 3-4 (Group 7)
- **Institution:** Polytechnic University of the Philippines – Sta. Mesa
- **Instructor:** Prof. Ria A. Sagum
- **Disclaimer:** Built solely for academic and educational demonstration; passwords, MFA codes, recovery codes, and session revocation are simulated in a local SQLite database.

---

## Formal FSM Model

The controller is formally defined as a 5-tuple Deterministic Finite-State Machine:

$$M = (Q, \Sigma, \delta, N, F)$$

Where:

- **States ($Q$):** $\{N, M, C, R, L, V, S\}$
- **Start State ($q_0$):** $N$ (`NORMAL`)
- **Accepting States ($F$):** $\{N, S\}$ (`NORMAL`, `RESTORED_MONITORING`)
- **Input Alphabet ($\Sigma$):** $\{n, u, h, p, f, c, r, v, x\}$ representing the 10 supported event identifiers in `fsm.py` (`normal_login` and `monitoring_complete` both map to symbol `n`, keyed distinctly by event name in `TRANSITIONS`).

### States ($Q$)

| Symbol | State Name | Accepting ($F$) | Sensitive Actions | Session Policy | Description |
| :---: | :--- | :---: | :---: | :---: | :--- |
| `N` | `NORMAL` | Yes | Allowed | `ACTIVE` | Normal access with no active restrictions (initial state). |
| `M` | `MONITORING` | No | Allowed | `ACTIVE` | Extra monitoring is active after unusual activity. |
| `C` | `MFA_CHALLENGE` | No | Blocked | `ACTIVE` | User needs to pass MFA before continuing. |
| `R` | `RESTRICTED` | No | Blocked | `ACTIVE` | Sensitive actions are blocked after failed checks. |
| `L` | `LOCKED` | No | Blocked | `REVOKED` | Account is locked and all sessions have been signed out. |
| `V` | `RECOVERY` | No | Blocked | `REVOKED` | Account is locked while recovery checks are in progress. |
| `S` | `RESTORED_MONITORING` | Yes | Allowed | `REVOKED` | Access is restored under monitoring, with old sessions signed out. |

### Input Events ($\Sigma$)

| Symbol | Event Identifier | Label | Simulated Role |
| :---: | :--- | :--- | :--- |
| `n` | `normal_login` | Normal Login | User |
| `u` | `new_device` | New Device / Location | User |
| `h` | `risk_increases` | Risk Increases | Admin |
| `p` | `mfa_passed` | MFA Passed | User |
| `f` | `mfa_failed` | MFA Failed | User |
| `c` | `continued_activity` | Continued Activity | Admin |
| `r` | `verified_recovery` | Verified Recovery | User |
| `v` | `verification_passed` | Verification Passed | Admin |
| `x` | `verification_failed` | Verification Failed | Admin |
| `n` | `monitoring_complete` | Monitoring Complete | Admin |

### State Transition Table ($\delta$)

Implemented in [`TRANSITIONS`](fsm.py#L91-L120) (`fsm.py`):

| Current State | Input Event | Symbol | Next State | Security Response |
| :--- | :--- | :---: | :--- | :--- |
| `NORMAL` (`N`) | `normal_login` | `n` | `NORMAL` (`N`) | Allow access |
| `NORMAL` (`N`) | `new_device` | `u` | `MONITORING` (`M`) | Allow with added checks |
| `MONITORING` (`M`) | `normal_login` | `n` | `NORMAL` (`N`) | Back to normal access |
| `MONITORING` (`M`) | `new_device` | `u` | `MONITORING` (`M`) | Continue monitoring |
| `MONITORING` (`M`) | `risk_increases` | `h` | `MFA_CHALLENGE` (`C`) | Require MFA |
| `MFA_CHALLENGE` (`C`) | `mfa_passed` | `p` | `MONITORING` (`M`) | MFA passed. Allow monitored access |
| `MFA_CHALLENGE` (`C`) | `mfa_failed` | `f` | `RESTRICTED` (`R`) | Block sensitive actions |
| `RESTRICTED` (`R`) | `normal_login` | `n` | `RESTRICTED` (`R`) | Keep account restricted |
| `RESTRICTED` (`R`) | `continued_activity` | `c` | `LOCKED` (`L`) | Lock account and sign out all sessions |
| `LOCKED` (`L`) | `verified_recovery` | `r` | `RECOVERY` (`V`) | Start account recovery |
| `RECOVERY` (`V`) | `verification_passed` | `v` | `RESTORED_MONITORING` (`S`) | Recovery passed. Restore access and sign out old sessions |
| `RECOVERY` (`V`) | `verification_failed` | `x` | `LOCKED` (`L`) | Recovery failed. Keep account locked |
| `RESTORED_MONITORING` (`S`) | `monitoring_complete` | `n` | `NORMAL` (`N`) | Monitoring done. Back to normal access |
| `RESTORED_MONITORING` (`S`) | `new_device` | `u` | `MONITORING` (`M`) | Unusual activity noticed. Keep monitoring |
| `RESTORED_MONITORING` (`S`) | `risk_increases` | `h` | `LOCKED` (`L`) | High risk during recovery. Lock account |

> **Unsafe Transition Blocking:** Any `(current_state, event)` pair not listed in `TRANSITIONS` is rejected by `process_event()` with `allowed = False`. The account remains in `current_state`, and the blocked attempt is still recorded in `audit_logs` (`allowed = 0`).

---

## Tech Stack & Project Structure

### Tech Stack
- **Backend:** Python with **Flask `3.1.2`** (`app.py`)
- **FSM Engine & Classifier:** Pure Python deterministic state machine and scenario classifier (`fsm.py`)
- **Database:** **SQLite** via Python's built-in `sqlite3` (`database.py`), creating `accountshield.db` in the project root by default (overrideable via `ACCOUNTSHIELD_DB_PATH`).
  - `accounts` table: `username` (PK), `current_state`, `session_status` (`ACTIVE`/`REVOKED`), `passphrase`, `failed_attempts`, `known_device_token`.
  - `audit_logs` table: `id` (PK), `timestamp`, `username`, `previous_state`, `event`, `next_state`, `response`, `allowed`.
  - Automatically seeds 3 mock accounts on startup: `test_user`, `juli_student`, and `juan_faculty`.
- **Frontend:** Server-rendered HTML templates (`templates/index.html`, `templates/login.html`) using vanilla CSS, vanilla JavaScript (`fetch`, `sessionStorage`, `postMessage`), and an inline SVG live FSM state diagram.
- **Testing:** Python `unittest` (`tests/test_accountshield.py`) with isolated temporary SQLite databases.

### Project Structure

```text
AccountShield/
├── .gitignore
├── app.py                              # Flask web server, REST API, and auth simulation routes
├── database.py                         # SQLite schema, migrations, seeding, and audit log persistence
├── fsm.py                              # FSM states, alphabet, transition table, engine, and classifier
├── requirements.txt                    # Python package dependencies (Flask==3.1.2)
├── AUTOMATA PROJECT - GROUP 7.pdf      # Course documentation & FSM specification
├── templates/
│   ├── index.html                      # Main dashboard (live SVG diagram, controls, transition table, logs)
│   └── login.html                      # Account login, MFA modal, and recovery flow UI
└── tests/
    └── test_accountshield.py           # Automated FSM & API integration test suite
```

---

## Local Installation & How to Run

### 1. Create and Activate a Virtual Environment

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux (Bash/Zsh):**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Start the Application

```bash
python app.py
```

By default, the server starts at **`http://127.0.0.1:5000`** (`ACCOUNTSHIELD_HOST=127.0.0.1`, `ACCOUNTSHIELD_PORT=5000`, `ACCOUNTSHIELD_DEBUG=true`).

- **FSM Simulator Dashboard:** `http://127.0.0.1:5000/`
- **Standalone Login Simulation:** `http://127.0.0.1:5000/login` (also accessible via the **Account Login Simulation** drawer on the dashboard)

### 4. Run the Automated Test Suite

```bash
python -m unittest discover -s tests -v
```

### Default Mock Credentials (For Manual Testing)
- **Seeded Usernames:** `test_user`, `juli_student`, `juan_faculty`
- **Default Password:** `demo1234`
- **MFA Code:** `123456`
- **Recovery Code:** `recover123`

---

## Testing Scenarios

Both the automated tests (`tests/test_accountshield.py`) and the interactive simulator cover these core flows:

1. **Normal Login & New Legitimate Device (`NORMAL → MONITORING → NORMAL`)**
   - Signing in from an unrecognized browser cookie (`new_device`), unusual location, or suspicious IP moves the account from `NORMAL` to `MONITORING`.
   - A subsequent clean login from the recognized device returns the account to `NORMAL` (`ACTIVE`).
2. **Risk Escalation (`NORMAL → MONITORING → MFA_CHALLENGE`)**
   - Repeated failed login attempts (1st failure moves `NORMAL → MONITORING`; reaching 3 failed attempts triggers `risk_increases`) or a user security report (`user_report: true`) while in `MONITORING` escalates the account to `MFA_CHALLENGE`.
   - Passing MFA (`123456` / `mfa_passed`) returns the account to `MONITORING`.
3. **MFA Failure, Restriction & Lockout (`MFA_CHALLENGE → RESTRICTED → LOCKED`)**
   - Failing MFA (`mfa_failed` or wrong code) transitions the account to `RESTRICTED`, blocking sensitive actions such as `change_password` (`/api/check-action` returns `allowed: false`).
   - Continued suspicious activity (`continued_activity` or another failed login while `RESTRICTED`) locks the account (`LOCKED`) and revokes sessions (`session_status = 'REVOKED'`).
4. **Invalid / Unsafe Transition Blocking**
   - Attempting disallowed transitions—such as `normal_login` while `LOCKED`, `MFA_CHALLENGE`, or `RECOVERY`—is rejected by `process_event()` (`allowed: false`). The state remains unchanged and the attempt is logged with `allowed = 0`.
   - Invalid events outside $\Sigma$ or malformed payloads return HTTP `400` without polluting `audit_logs`.
5. **Account Recovery & Restored Monitoring (`LOCKED → RECOVERY → RESTORED_MONITORING → NORMAL`)**
   - Starting recovery (`verified_recovery` / **Forgot password?**) moves `LOCKED → RECOVERY` (rejected if the account is not `LOCKED`).
   - Submitting an invalid recovery code (`verification_failed`) falls back to `LOCKED`.
   - Submitting the valid recovery code (`recover123` / `verification_passed`) transitions `RECOVERY → RESTORED_MONITORING` with old sessions revoked (`REVOKED`).
   - From `RESTORED_MONITORING`, a clean recognized login (`monitoring_complete`) restores `NORMAL` (`ACTIVE`), whereas `new_device` returns to `MONITORING` and `risk_increases` (or a wrong password) immediately re-locks the account to `LOCKED`.

---

## Contributors (Group 7)

| Name | Role |
| :--- | :--- |
| **Bea, Edriane Josh M.** | FSM and Backend Developer |
| **Bornales, Michelle Ann A.** | Project Coordinator and Research Lead |
| **Rio, Christine B.** | FSM Designer and Evaluator |
| **Sy, Ranz Ysmael R.** | Interface and Data Management Developer |
