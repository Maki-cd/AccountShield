# fsm.py
"""Deterministic Finite-State Machine (FSM) for AccountShield."""

STATES = {
    "NORMAL",
    "MONITORING",
    "MFA_CHALLENGE",
    "RESTRICTED",
    "LOCKED",
    "RECOVERY",
    "RESTORED_MONITORING",
}

ACCEPTING_STATES = {"NORMAL", "RESTORED_MONITORING"}

STATE_METADATA = {
    "NORMAL": {
        "symbol": "N",
        "label": "Normal",
        "description": "Normal access with no active restrictions.",
        "accepting": True,
        "allow_sensitive_actions": True,
        "session_policy": "ACTIVE",
    },
    "MONITORING": {
        "symbol": "M",
        "label": "Monitoring",
        "description": "Extra monitoring is active after unusual activity.",
        "accepting": False,
        "allow_sensitive_actions": True,
        "session_policy": "ACTIVE",
    },
    "MFA_CHALLENGE": {
        "symbol": "C",
        "label": "MFA Challenge",
        "description": "User needs to pass MFA before continuing.",
        "accepting": False,
        "allow_sensitive_actions": False,
        "session_policy": "ACTIVE",
    },
    "RESTRICTED": {
        "symbol": "R",
        "label": "Restricted",
        "description": "Sensitive actions are blocked after failed checks.",
        "accepting": False,
        "allow_sensitive_actions": False,
        "session_policy": "ACTIVE",
    },
    "LOCKED": {
        "symbol": "L",
        "label": "Locked",
        "description": "Account is locked and all sessions have been signed out.",
        "accepting": False,
        "allow_sensitive_actions": False,
        "session_policy": "REVOKED",
    },
    "RECOVERY": {
        "symbol": "V",
        "label": "Recovery",
        "description": "Account is locked while recovery checks are in progress.",
        "accepting": False,
        "allow_sensitive_actions": False,
        "session_policy": "REVOKED",
    },
    "RESTORED_MONITORING": {
        "symbol": "S",
        "label": "Restored Monitoring",
        "description": "Access is restored under monitoring, with old sessions signed out.",
        "accepting": True,
        "allow_sensitive_actions": True,
        "session_policy": "REVOKED",
    },
}

EVENT_METADATA = {
    "normal_login": {"symbol": "n", "label": "Normal Login", "role": "user"},
    "new_device": {"symbol": "u", "label": "New Device / Location", "role": "user"},
    "risk_increases": {"symbol": "h", "label": "Risk Increases", "role": "admin"},
    "mfa_passed": {"symbol": "p", "label": "MFA Passed", "role": "user"},
    "mfa_failed": {"symbol": "f", "label": "MFA Failed", "role": "user"},
    "continued_activity": {"symbol": "c", "label": "Continued Activity", "role": "admin"},
    "verified_recovery": {"symbol": "r", "label": "Verified Recovery", "role": "user"},
    "verification_passed": {"symbol": "v", "label": "Verification Passed", "role": "admin"},
    "verification_failed": {"symbol": "x", "label": "Verification Failed", "role": "admin"},
    "monitoring_complete": {"symbol": "n", "label": "Monitoring Complete", "role": "admin"},
}

VALID_EVENTS = set(EVENT_METADATA.keys())

# Transition Table: (Current State, Event) -> (Next State, Response)
TRANSITIONS = {
    # From NORMAL
    ("NORMAL", "normal_login"): ("NORMAL", "Allow access"),
    ("NORMAL", "new_device"): ("MONITORING", "Allow with added checks"),

    # From MONITORING
    ("MONITORING", "normal_login"): ("NORMAL", "Back to normal access"),
    ("MONITORING", "new_device"): ("MONITORING", "Continue monitoring"),
    ("MONITORING", "risk_increases"): ("MFA_CHALLENGE", "Require MFA"),

    # From MFA_CHALLENGE
    ("MFA_CHALLENGE", "mfa_passed"): ("MONITORING", "MFA passed. Allow monitored access"),
    ("MFA_CHALLENGE", "mfa_failed"): ("RESTRICTED", "Block sensitive actions"),

    # From RESTRICTED
    ("RESTRICTED", "normal_login"): ("RESTRICTED", "Keep account restricted"),
    ("RESTRICTED", "continued_activity"): ("LOCKED", "Lock account and sign out all sessions"),

    # From LOCKED
    ("LOCKED", "verified_recovery"): ("RECOVERY", "Start account recovery"),

    # From RECOVERY
    ("RECOVERY", "verification_passed"): ("RESTORED_MONITORING", "Recovery passed. Restore access and sign out old sessions"),
    ("RECOVERY", "verification_failed"): ("LOCKED", "Recovery failed. Keep account locked"),

    # From RESTORED_MONITORING
    ("RESTORED_MONITORING", "monitoring_complete"): ("NORMAL", "Monitoring done. Back to normal access"),
    ("RESTORED_MONITORING", "new_device"): ("MONITORING", "Unusual activity noticed. Keep monitoring"),
    ("RESTORED_MONITORING", "risk_increases"): ("LOCKED", "High risk during recovery. Lock account"),
}


def is_valid_event(event: object) -> bool:
    """Return True if event is a string belonging to the FSM input alphabet."""
    return isinstance(event, str) and event in VALID_EVENTS


def process_event(current_state: str, event: str) -> dict:
    """Evaluate an event against current_state and return the transition result."""
    if current_state not in STATES:
        raise ValueError(f"Unknown state '{current_state}'.")
    if not is_valid_event(event):
        raise ValueError(f"Unknown event '{event}' not in FSM alphabet.")

    key = (current_state, event)

    if key in TRANSITIONS:
        next_state, response = TRANSITIONS[key]
        meta = STATE_METADATA[next_state]
        return {
            "allowed": True,
            "previous_state": current_state,
            "event": event,
            "next_state": next_state,
            "response": response,
            "session_status": meta["session_policy"],
            "sensitive_actions_allowed": meta["allow_sensitive_actions"],
        }

    # Block unsafe transitions (e.g., normal_login while LOCKED)
    meta = STATE_METADATA[current_state]
    return {
        "allowed": False,
        "previous_state": current_state,
        "event": event,
        "next_state": current_state,
        "response": f"{event} isn't allowed while {meta['label']}.",
        "session_status": meta["session_policy"],
        "sensitive_actions_allowed": meta["allow_sensitive_actions"],
    }


def classify_scenario(payload: dict, current_state: str = "NORMAL") -> tuple[str, str]:
    """Validate and classify simulated account activity into an FSM input event.

    Uses predefined simulation categories (login result, failed attempts,
    device/location/IP status, and user security reports) per Section IV.B.
    """
    if not isinstance(payload, dict):
        raise ValueError("Scenario payload must be a JSON object.")

    user_report = payload.get("user_report", False)
    if not isinstance(user_report, bool):
        raise ValueError("user_report must be true or false.")
    if user_report:
        return "risk_increases", "User reported suspicious activity"

    login_result = payload.get("login_result", "success")
    if login_result not in {"success", "failed"}:
        raise ValueError("login_result must be 'success' or 'failed'.")

    failed_attempts = payload.get("failed_attempts", 0)
    if not isinstance(failed_attempts, int) or isinstance(failed_attempts, bool) or failed_attempts < 0:
        raise ValueError("failed_attempts must be a non-negative integer.")

    device_status = payload.get("device_status", "known")
    if device_status not in {"known", "new"}:
        raise ValueError("device_status must be 'known' or 'new'.")

    location_status = payload.get("location_status", "normal")
    if location_status not in {"normal", "unusual"}:
        raise ValueError("location_status must be 'normal' or 'unusual'.")

    ip_reputation = payload.get("ip_reputation", "clean")
    if ip_reputation not in {"clean", "suspicious", "malicious"}:
        raise ValueError("ip_reputation must be 'clean', 'suspicious', or 'malicious'.")

    if ip_reputation == "malicious" or failed_attempts >= 3:
        if current_state == "RESTRICTED":
            return (
                "continued_activity",
                "Repeated failures or a malicious IP while Restricted",
            )
        return (
            "risk_increases",
            "3+ failed logins or a malicious IP",
        )

    if login_result == "failed":
        if current_state == "RESTRICTED":
            return (
                "continued_activity",
                "Failed login while Restricted",
            )
        return (
            "new_device" if current_state == "NORMAL" else "risk_increases",
            "Failed login attempt",
        )

    if device_status == "new" or location_status == "unusual" or ip_reputation == "suspicious":
        return (
            "new_device",
            "New device, unusual location, or suspicious IP",
        )

    return (
        "normal_login",
        "Clean login from a known device and location",
    )


def check_sensitive_action(current_state: str, action_name: str = "sensitive_action") -> dict:
    """Evaluate whether a simulated sensitive action is permitted in current_state."""
    if current_state not in STATES:
        raise ValueError(f"Unknown state '{current_state}'.")

    meta = STATE_METADATA[current_state]
    allowed = meta["allow_sensitive_actions"]
    if allowed:
        message = f"Sensitive action '{action_name}' is allowed in {current_state}."
    elif current_state == "MFA_CHALLENGE":
        message = f"Finish MFA first before running '{action_name}'."
    else:
        message = f"Sensitive action '{action_name}' is blocked while in {current_state}."

    return {
        "action": action_name,
        "state": current_state,
        "allowed": allowed,
        "message": message,
    }


def get_transition_table() -> list[dict]:
    """Return the FSM transition rules as a serializable list for UI/API inspection."""
    return [
        {
            "current_state": state,
            "event": event,
            "event_symbol": EVENT_METADATA[event]["symbol"],
            "next_state": next_state,
            "response": response,
        }
        for (state, event), (next_state, response) in TRANSITIONS.items()
    ]


def get_fsm_metadata() -> dict:
    """Return full FSM definition (states, events, transitions) for the frontend."""
    return {
        "states": STATE_METADATA,
        "accepting_states": sorted(ACCEPTING_STATES),
        "events": EVENT_METADATA,
        "transitions": get_transition_table(),
    }
