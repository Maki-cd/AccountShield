from flask import Flask, render_template, request, jsonify
import database as db
from fsm import process_event

app = Flask(__name__)
db.init_db()

DEFAULT_USER = "test_user"


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status", methods=["GET"])
def status():
    state = db.get_account_state(DEFAULT_USER)
    logs = db.get_audit_logs(DEFAULT_USER)
    return jsonify({"username": DEFAULT_USER, "state": state, "logs": logs})


@app.route("/api/event", methods=["POST"])
def trigger_event():
    data = request.get_json()
    event = data.get("event")
    current_state = db.get_account_state(DEFAULT_USER)

    result = process_event(current_state, event)
    db.update_state_and_log(DEFAULT_USER, result)

    return jsonify({
        "result": result,
        "state": db.get_account_state(DEFAULT_USER),
        "logs": db.get_audit_logs(DEFAULT_USER)
    })


@app.route("/api/reset", methods=["POST"])
def reset():
    db.reset_account(DEFAULT_USER)
    return jsonify({"state": "NORMAL", "logs": []})


if __name__ == "__main__":
    app.run(debug=True)