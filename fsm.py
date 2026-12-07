# fsm.py

STATES = {
    "NORMAL",
    "MONITORING",
    "MFA_CHALLENGE",
    "RESTRICTED",
    "LOCKED",
    "RECOVERY",
    "RESTORED_MONITORING",
}

# Transition Table: (Current State, Event) -> (Next State, Response)
TRANSITIONS = {
    # From NORMAL
    ("NORMAL", "normal_login"): ("NORMAL", "Allow access"),
    ("NORMAL", "new_device"): ("MONITORING", "Allow with added checks"),

    # From MONITORING
    ("MONITORING", "normal_login"): ("NORMAL", "Return to normal status"),
    ("MONITORING", "new_device"): ("MONITORING", "Continue monitoring"),
    ("MONITORING", "risk_increases"): ("MFA_CHALLENGE", "Require MFA"),

    # From MFA_CHALLENGE
    ("MFA_CHALLENGE", "mfa_passed"): ("MONITORING", "Permit monitored access"),
    ("MFA_CHALLENGE", "mfa_failed"): ("RESTRICTED", "Block sensitive actions"),

    # From RESTRICTED
    ("RESTRICTED", "normal_login"): ("RESTRICTED", "Maintain restrictions"),
    ("RESTRICTED", "continued_activity"): ("LOCKED", "Block access and revoke sessions"),

    # From LOCKED
    ("LOCKED", "verified_recovery"): ("RECOVERY", "Begin recovery verification"),

    # From RECOVERY
    ("RECOVERY", "verification_passed"): ("RESTORED_MONITORING", "Revoke old sessions and restore"),
    ("RECOVERY", "verification_failed"): ("LOCKED", "Recovery failed; keep account locked"),

    # From RESTORED_MONITORING
    ("RESTORED_MONITORING", "monitoring_complete"): ("NORMAL", "Return to normal status"),
    ("RESTORED_MONITORING", "new_device"): ("MONITORING", "Flag unusual activity"),
    ("RESTORED_MONITORING", "risk_increases"): ("LOCKED", "High risk during restoration; lock account"),
}


def process_event(current_state: str, event: str) -> dict:
    """Evaluates an event against the current state and returns the transition result."""
    key = (current_state, event)

    if key in TRANSITIONS:
        next_state, response = TRANSITIONS[key]
        return {
            "allowed": True,
            "previous_state": current_state,
            "event": event,
            "next_state": next_state,
            "response": response,
        }

    # Block unsafe transitions (e.g., normal_login while LOCKED)
    return {
        "allowed": False,
        "previous_state": current_state,
        "event": event,
        "next_state": current_state,
        "response": f"Blocked unsafe transition: '{event}' is not permitted in state {current_state}.",
    }