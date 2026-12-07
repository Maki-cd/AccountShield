# app.py
"""Flask web application for the AccountShield FSM simulator."""

import os
from pathlib import Path

from flask import Flask, jsonify, render_template, request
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
