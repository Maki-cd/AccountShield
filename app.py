# app.py
from flask import Flask, render_template, request, jsonify
import database as db
from fsm import AccountShieldDFA

app = Flask(__name__)
db.init_db()
dfa = AccountShieldDFA()

USER = "test_user"
VALID_PASS = "secret123"
VALID_OTP = "123456"
VALID_RECOVERY_CODE = "VERIFY-2026"

def build_payload(last_result=None):
    acc = db.get_account(USER)
    state = acc["current_state"]
    return {
        "state": state,
        "state_label": dfa.Q[state],
        "in_accepting_set": dfa.is_accepting(state),
        "input_tape": acc["input_tape"],
        "failed_attempts": acc["failed_attempts"],
        "is_logged_in": bool(acc["is_logged_in"]),
        "logs": db.get_logs(USER),
        "last_result": last_result,
    }

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/status", methods=["GET"])
def status():
    return jsonify(build_payload())

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json()
    password = data.get("password", "")
    device = data.get("device", "trusted")
    location = data.get("location", "Manila, PH")

    acc = db.get_account(USER)
    state = acc["current_state"]
    fails = acc["failed_attempts"]

    # Classify the login attempt into an alphabet symbol ∈ Σ
    if password != VALID_PASS:
        fails += 1
        symbol = "h" if fails >= 2 else "u"
        action_desc = f"Wrong password (#{fails}) from {location}"
        result = dfa.delta(state, symbol)
        logged_in = 0
    else:
        fails = 0
        unusual_device = (device != "trusted")
        unusual_loc = (location != "Manila, PH")

        if unusual_device and unusual_loc:
            symbol = "h"
            action_desc = f"High-risk login: Unknown device + {location}"
        elif unusual_device or unusual_loc:
            symbol = "u"
            action_desc = f"Unusual login ({device}, {location})"
        else:
            symbol = "n"
            action_desc = f"Normal login (Trusted device, {location})"

        result = dfa.delta(state, symbol)
        # User enters dashboard only if next state permits a session
        logged_in = 1 if result["next_state"] in {"N", "M", "R", "S"} else 0

    db.save_transition(USER, action_desc, result, fails, logged_in)
    return jsonify(build_payload(result))

@app.route("/api/mfa", methods=["POST"])
def mfa():
    code = request.get_json().get("otp", "")
    acc = db.get_account(USER)
    symbol = "p" if code == VALID_OTP else "f"
    action_desc = "Entered valid OTP" if symbol == "p" else f"Entered wrong OTP ({code or 'empty'})"

    result = dfa.delta(acc["current_state"], symbol)
    logged_in = 1 if result["next_state"] in {"S", "R"} else 0
    db.save_transition(USER, action_desc, result, 0, logged_in)
    return jsonify(build_payload(result))

@app.route("/api/action", methods=["POST"])
def account_action():
    action_type = request.get_json().get("action", "")
    acc = db.get_account(USER)
    state = acc["current_state"]

    if action_type == "logout":
        # Pure UI logout without changing security state
        conn = db.sqlite3.connect(db.DB_NAME)
        conn.execute("UPDATE accounts SET is_logged_in = 0 WHERE username = ?", (USER,))
        conn.commit()
        conn.close()
        return jsonify(build_payload())

    if action_type == "view_profile":
        result = dfa.delta(state, "n")
        action_desc = "Viewed account profile"
        logged_in = 1
    else:
        # Sensitive action (Change Password / Email)
        if state == "R":
            symbol = "c"
            action_desc = f"Attempted '{action_type}' while RESTRICTED"
        elif state == "M":
            symbol = "h"
            action_desc = f"Attempted '{action_type}' while under MONITORING"
        else:
            symbol = "n"
            action_desc = f"Completed '{action_type}'"
        result = dfa.delta(state, symbol)
        logged_in = 0 if result["next_state"] in {"C", "L"} else 1

    db.save_transition(USER, action_desc, result, acc["failed_attempts"], logged_in)
    return jsonify(build_payload(result))

@app.route("/api/recovery", methods=["POST"])
def recovery():
    data = request.get_json()
    step = data.get("step")
    acc = db.get_account(USER)

    if step == "request":
        result = dfa.delta(acc["current_state"], "r")
        action_desc = "Submitted verified recovery request"
        logged_in = 0
    else:
        code = data.get("code", "")
        symbol = "v" if code == VALID_RECOVERY_CODE else "x"
        action_desc = "Passed identity verification" if symbol == "v" else "Failed identity verification"
        result = dfa.delta(acc["current_state"], symbol)
        logged_in = 1 if result["next_state"] == "S" else 0

    db.save_transition(USER, action_desc, result, 0, logged_in)
    return jsonify(build_payload(result))

@app.route("/api/reset", methods=["POST"])
def reset():
    db.reset_account(USER)
    return jsonify(build_payload())

if __name__ == "__main__":
    app.run(debug=True)
