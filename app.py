# app.py
"""Flask web application for the AccountShield FSM simulator."""

import os
from pathlib import Path
import secrets

from flask import Flask, jsonify, make_response, render_template, request
import database as db
from fsm import (
    STATE_METADATA,
    VALID_EVENTS,
    check_sensitive_action,
    classify_scenario,
    get_fsm_metadata,
    is_valid_event,
    process_event,
)


def create_app(db_name: str | Path = db.DB_NAME) -> Flask:
    """Create and configure the AccountShield Flask application."""
    app = Flask(__name__)
    app.config["DB_NAME"] = str(db_name)
    db.init_db(db_name=app.config["DB_NAME"])

    def _get_db() -> str:
        return app.config["DB_NAME"]

    def _parse_json_object(allow_empty: bool = False) -> tuple[dict | None, tuple | None]:
        """Parse a JSON request body and ensure it is a dict."""
        if allow_empty and (not request.data or not request.data.strip()):
            return {}, None
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return None, (jsonify({"error": "Send a valid JSON object in the request body."}), 400)
        return data, None

    def _resolve_account(username: str | None) -> tuple[dict | None, tuple | None]:
        """Look up an account by username (defaulting to DEFAULT_USER)."""
        target = username or db.DEFAULT_USER
        if not isinstance(target, str) or not target.strip():
            return None, (jsonify({"error": "Please enter a valid username."}), 400)
        account = db.get_account(target, db_name=_get_db())
        if account is None:
            return None, (jsonify({"error": f"Could not find account '{target}'."}), 404)
        return account, None

    def _build_status_payload(username: str) -> dict:
        account = db.get_account(username, db_name=_get_db())
        state = account["current_state"]
        return {
            "username": account["username"],
            "state": state,
            "session_status": account["session_status"],
            "sensitive_actions_allowed": STATE_METADATA[state]["allow_sensitive_actions"],
            "logs": db.get_audit_logs(username, db_name=_get_db()),
            "accounts": db.list_accounts(db_name=_get_db()),
        }

    def _execute_and_persist(account: dict, event: str) -> dict:
        """Process a validated FSM event, persist state/log, and build response payload."""
        result = process_event(account["current_state"], event)
        db.update_state_and_log(account["username"], result, db_name=_get_db())
        payload = _build_status_payload(account["username"])
        payload["result"] = result
        return payload

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/login")
    def login_page():
        return render_template("login.html")

    @app.route("/api/fsm", methods=["GET"])
    def fsm_definition():
        return jsonify(get_fsm_metadata())

    @app.route("/api/accounts", methods=["GET"])
    def accounts():
        return jsonify({"accounts": db.list_accounts(db_name=_get_db())})

    @app.route("/api/status", methods=["GET"])
    def status():
        account, err = _resolve_account(request.args.get("username"))
        if err:
            return err
        return jsonify(_build_status_payload(account["username"]))

    @app.route("/api/event", methods=["POST"])
    def trigger_event():
        data, err = _parse_json_object()
        if err:
            return err

        account, err = _resolve_account(data.get("username"))
        if err:
            return err

        event = data.get("event")
        if not is_valid_event(event):
            return (
                jsonify({
                    "error": f"Invalid event '{event}'. Valid events: {sorted(VALID_EVENTS)}",
                }),
                400,
            )

        return jsonify(_execute_and_persist(account, event))

    @app.route("/api/classify-event", methods=["POST"])
    def classify_and_trigger():
        data, err = _parse_json_object()
        if err:
            return err

        account, err = _resolve_account(data.get("username"))
        if err:
            return err

        try:
            classified_event, reason = classify_scenario(data, current_state=account["current_state"])
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        payload = _execute_and_persist(account, classified_event)
        payload["classified_event"] = classified_event
        payload["classification_reason"] = reason
        return jsonify(payload)

    @app.route("/api/check-action", methods=["POST"])
    def check_action():
        data, err = _parse_json_object()
        if err:
            return err

        account, err = _resolve_account(data.get("username"))
        if err:
            return err

        action_name = data.get("action", "change_password")
        if not isinstance(action_name, str) or not action_name.strip():
            return jsonify({"error": "Please provide a valid action name."}), 400

        check = check_sensitive_action(account["current_state"], action_name=action_name.strip())
        check["username"] = account["username"]
        check["session_status"] = account["session_status"]
        return jsonify(check)

    @app.route("/api/audit-logs/clear", methods=["DELETE", "POST"])
    def clear_history():
        data, err = _parse_json_object(allow_empty=True)
        if err:
            return err

        clear_all = data.get("all", False)
        if not isinstance(clear_all, bool):
            return jsonify({"error": "'all' must be true or false."}), 400

        account, err = _resolve_account(data.get("username"))
        if err:
            return err

        target_user = None if clear_all else account["username"]
        deleted_count = db.clear_audit_logs(username=target_user, db_name=_get_db())

        payload = _build_status_payload(account["username"])
        payload["deleted_count"] = deleted_count
        payload["cleared_all"] = clear_all
        return jsonify(payload)

    @app.route("/api/auth/accounts", methods=["GET", "POST"])
    def auth_accounts():
        if request.method == "GET":
            accounts_list = db.list_accounts(db_name=_get_db())
            usernames = [acc["username"] for acc in accounts_list]
            passphrases = {}
            for name in usernames:
                auth_acct = db.get_auth_account(name, db_name=_get_db())
                if auth_acct:
                    passphrases[name] = auth_acct["passphrase"]
            return jsonify({"accounts": usernames, "passphrases": passphrases})

        data, err = _parse_json_object()
        if err:
            return err

        username = data.get("username")
        password = data.get("password", db.DEFAULT_PASSPHRASE)
        if not isinstance(username, str) or not username.strip():
            return jsonify({"message": "Please enter a valid username.", "next_step": "none"}), 400
        if not isinstance(password, str) or not password:
            return jsonify({"message": "Please enter a valid password.", "next_step": "none"}), 400

        try:
            account = db.create_test_account(username, passphrase=password, db_name=_get_db())
        except FileExistsError as exc:
            return jsonify({"message": str(exc), "next_step": "none"}), 409
        except ValueError as exc:
            return jsonify({"message": str(exc), "next_step": "none"}), 400

        return jsonify({
            "message": f"Created test account '{account['username']}'. You can now log in.",
            "username": account["username"],
            "next_step": "none",
        }), 201

    @app.route("/api/auth/login", methods=["POST"])
    def auth_login():
        data, err = _parse_json_object()
        if err:
            return jsonify({"message": "Please submit valid login details.", "next_step": "none"}), 400

        username = data.get("username")
        password = data.get("password")
        if not isinstance(username, str) or not username.strip() or not isinstance(password, str) or not password:
            return jsonify({"message": "Please enter both username and password.", "next_step": "none"}), 400

        clean_username = username.strip()
        account = db.get_auth_account(clean_username, db_name=_get_db())
        if account is None:
            return jsonify({"message": f"Account '{clean_username}' was not found.", "next_step": "none"}), 404

        state = account["current_state"]
        device_token = request.cookies.get("accountshield_device") or secrets.token_hex(8)

        if state == "LOCKED":
            result = process_event(state, "normal_login")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            return jsonify({
                "message": "This account is locked. Use Forgot password? to start account recovery.",
                "next_step": "recovery",
            }), 403

        if state == "RECOVERY":
            result = process_event(state, "normal_login")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            return jsonify({
                "message": "Recovery is already in progress. Use Forgot password? to enter your recovery code.",
                "next_step": "recovery_code",
            }), 403

        if state == "MFA_CHALLENGE":
            result = process_event(state, "normal_login")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            return jsonify({
                "message": "Verification is required before signing in. Enter your MFA code.",
                "next_step": "mfa",
            }), 403

        different_location = bool(data.get("different_location", False))
        ip_reputation = data.get("ip_reputation", "clean")
        user_report = bool(data.get("user_report", False))

        if password != account["passphrase"]:
            failures = account["failed_attempts"] + 1
            if state == "RESTRICTED":
                event = "continued_activity"
                msg = "Account locked due to continued suspicious activity. Active sessions have been signed out."
                status_code = 403
                next_step = "recovery"
            elif state in {"MONITORING", "RESTORED_MONITORING"} and (user_report or ip_reputation == "malicious"):
                event = "risk_increases"
                msg = "Incorrect password. Please try again."
                status_code = 401
                next_step = "none"
            elif state == "NORMAL" or (state == "MONITORING" and failures < 3):
                event = "new_device"
                remaining = max(1, 3 - failures)
                attempts_word = "attempt" if remaining == 1 else "attempts"
                msg = f"Incorrect password. {remaining} {attempts_word} remaining before MFA verification."
                status_code = 401
                next_step = "none"
            else:
                event = "risk_increases"
                status_code = 401
                next_step = "none"
                msg = "Incorrect password. Please try again."

            result = process_event(state, event)
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            db.update_login_tracking(clean_username, failed_attempts=failures, db_name=_get_db())

            if result["next_state"] == "MFA_CHALLENGE":
                msg = "Unusual sign-in activity detected. MFA verification is required."
                next_step = "mfa"
            elif result["next_state"] == "LOCKED":
                msg = "Account locked due to suspicious sign-in attempts."
                status_code = 403
                next_step = "recovery"

            return jsonify({"message": msg, "next_step": next_step}), status_code

        is_known_device = bool(account["known_device_token"]) and account["known_device_token"] == device_token
        if "device_status" in data:
            is_new_device = data.get("device_status") == "new"
        else:
            is_new_device = not is_known_device

        if state == "RESTRICTED" and (user_report or ip_reputation == "malicious"):
            result = process_event("RESTRICTED", "continued_activity")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            return jsonify({
                "message": "Account locked due to continued suspicious activity. Active sessions have been signed out.",
                "next_step": "recovery",
            }), 403

        if state in {"MONITORING", "RESTORED_MONITORING"} and (user_report or ip_reputation == "malicious"):
            result = process_event(state, "risk_increases")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            if result["next_state"] == "MFA_CHALLENGE":
                return jsonify({
                    "message": "Unusual sign-in activity detected. MFA verification is required.",
                    "next_step": "mfa",
                }), 403
            return jsonify({
                "message": "Account locked due to high risk during restoration.",
                "next_step": "recovery",
            }), 403

        if state == "RESTRICTED":
            event = "normal_login"
            msg = f"Signed in as {clean_username}. Sensitive actions remain restricted."
        elif different_location:
            event = "new_device"
            msg = f"Signed in as {clean_username} from a different location. Extra monitoring is active."
        elif is_new_device or ip_reputation == "suspicious" or (ip_reputation == "malicious" and state == "NORMAL"):
            event = "new_device"
            msg = f"Signed in as {clean_username} from a new device. Extra monitoring is active."
        elif state == "RESTORED_MONITORING":
            event = "monitoring_complete"
            msg = f"Signed in as {clean_username}. Monitoring is complete and normal access is restored."
        else:
            event = "normal_login"
            msg = f"Signed in as {clean_username}."

        result = process_event(state, event)
        db.update_state_and_log(clean_username, result, db_name=_get_db())
        db.update_login_tracking(
            clean_username,
            failed_attempts=0,
            known_device_token=device_token,
            db_name=_get_db(),
        )

        response = make_response(
            jsonify({"message": msg, "next_step": "signed_in", "username": clean_username}),
            200,
        )
        response.set_cookie("accountshield_device", device_token, httponly=True, samesite="Lax")
        return response

    @app.route("/api/auth/verify-mfa", methods=["POST"])
    def auth_verify_mfa():
        data, err = _parse_json_object()
        if err:
            return jsonify({"message": "Please submit a valid verification request.", "next_step": "none"}), 400

        username = data.get("username")
        code = data.get("code")
        if not isinstance(username, str) or not username.strip() or not isinstance(code, str) or not code.strip():
            return jsonify({"message": "Please enter your username and MFA code.", "next_step": "mfa"}), 400

        clean_username = username.strip()
        account = db.get_auth_account(clean_username, db_name=_get_db())
        if account is None:
            return jsonify({"message": f"Account '{clean_username}' was not found.", "next_step": "none"}), 404

        state = account["current_state"]
        if state != "MFA_CHALLENGE":
            result = process_event(state, "mfa_passed")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            return jsonify({
                "message": "No MFA verification is currently required for this account.",
                "next_step": "none",
            }), 400

        device_token = request.cookies.get("accountshield_device") or secrets.token_hex(8)
        if code.strip() == db.DEFAULT_MFA_CODE:
            result = process_event("MFA_CHALLENGE", "mfa_passed")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            db.update_login_tracking(
                clean_username,
                failed_attempts=0,
                known_device_token=device_token,
                db_name=_get_db(),
            )
            response = make_response(
                jsonify({
                    "message": f"Verification passed. Signed in as {clean_username}.",
                    "next_step": "signed_in",
                    "username": clean_username,
                }),
                200,
            )
            response.set_cookie("accountshield_device", device_token, httponly=True, samesite="Lax")
            return response

        result = process_event("MFA_CHALLENGE", "mfa_failed")
        db.update_state_and_log(clean_username, result, db_name=_get_db())
        return jsonify({
            "message": "Verification failed. Account access is now restricted.",
            "next_step": "none",
        }), 401

    @app.route("/api/auth/recover", methods=["POST"])
    def auth_recover():
        data, err = _parse_json_object()
        if err:
            return jsonify({"message": "Please submit a valid recovery request.", "next_step": "none"}), 400

        username = data.get("username")
        if not isinstance(username, str) or not username.strip():
            return jsonify({"message": "Please enter your username first.", "next_step": "none"}), 400

        clean_username = username.strip()
        account = db.get_auth_account(clean_username, db_name=_get_db())
        if account is None:
            return jsonify({"message": f"Account '{clean_username}' was not found.", "next_step": "none"}), 404

        state = account["current_state"]
        if state == "RECOVERY":
            return jsonify({
                "message": "Recovery is already in progress. Enter your recovery verification code.",
                "next_step": "recovery_code",
            }), 200

        result = process_event(state, "verified_recovery")
        db.update_state_and_log(clean_username, result, db_name=_get_db())
        if not result["allowed"]:
            return jsonify({
                "message": "Account recovery is only needed when the account is locked.",
                "next_step": "none",
            }), 400

        return jsonify({
            "message": "Recovery started. Enter your recovery verification code to restore access.",
            "next_step": "recovery_code",
        }), 200

    @app.route("/api/auth/verify-recovery", methods=["POST"])
    def auth_verify_recovery():
        data, err = _parse_json_object()
        if err:
            return jsonify({"message": "Please submit a valid recovery verification request.", "next_step": "none"}), 400

        username = data.get("username")
        code = data.get("code")
        if not isinstance(username, str) or not username.strip() or not isinstance(code, str) or not code.strip():
            return jsonify({"message": "Please enter your username and recovery code.", "next_step": "recovery_code"}), 400

        clean_username = username.strip()
        account = db.get_auth_account(clean_username, db_name=_get_db())
        if account is None:
            return jsonify({"message": f"Account '{clean_username}' was not found.", "next_step": "none"}), 404

        state = account["current_state"]
        if state != "RECOVERY":
            result = process_event(state, "verification_passed")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            return jsonify({
                "message": "No recovery verification is currently active for this account.",
                "next_step": "none",
            }), 400

        device_token = request.cookies.get("accountshield_device") or secrets.token_hex(8)
        if code.strip() == db.DEFAULT_RECOVERY_CODE:
            result = process_event("RECOVERY", "verification_passed")
            db.update_state_and_log(clean_username, result, db_name=_get_db())
            db.update_login_tracking(
                clean_username,
                failed_attempts=0,
                known_device_token=device_token,
                db_name=_get_db(),
            )
            response = make_response(
                jsonify({
                    "message": "Account restored and old sessions signed out. You can now log in.",
                    "next_step": "none",
                    "username": clean_username,
                }),
                200,
            )
            response.set_cookie("accountshield_device", device_token, httponly=True, samesite="Lax")
            return response

        result = process_event("RECOVERY", "verification_failed")
        db.update_state_and_log(clean_username, result, db_name=_get_db())
        return jsonify({
            "message": "Recovery verification failed. Account remains locked.",
            "next_step": "recovery",
        }), 401

    @app.route("/api/reset", methods=["POST"])
    def reset():
        data, err = _parse_json_object(allow_empty=True)
        if err:
            return err

        account, err = _resolve_account(data.get("username"))
        if err:
            return err

        db.reset_account(account["username"], db_name=_get_db())
        return jsonify(_build_status_payload(account["username"]))

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("ACCOUNTSHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("ACCOUNTSHIELD_PORT", "5000"))
    debug = os.environ.get("ACCOUNTSHIELD_DEBUG", "true").lower() in {"1", "true", "yes"}
    app.run(host=host, port=port, debug=debug)
