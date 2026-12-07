# fsm.py

class AccountShieldDFA:
    """
    Formal Deterministic Finite Automaton: M = (Q, Sigma, delta, q0, F)
    Matches Figure 3 of AccountShield FSM.
    """
    # Q: Finite set of states
    Q = {
        "N": "NORMAL",
        "M": "MONITORING",
        "C": "MFA_CHALLENGE",
        "R": "RESTRICTED",
        "L": "LOCKED",
        "V": "RECOVERY",
        "S": "RESTORED_MONITORING",
    }

    # Sigma (Σ): Finite input alphabet
    SIGMA = {
        "n": "Normal Login / Clean Activity",
        "u": "Unusual Device or Location",
        "h": "High Risk / Repeated Failures",
        "p": "MFA Passed",
        "f": "MFA Failed",
        "c": "Continued Suspicious Activity",
        "r": "Verified Recovery Request",
        "v": "Recovery Verification Passed",
        "x": "Recovery Verification Failed",
    }

    # q0: Start state
    q0 = "N"

    # F: Set of accepting (safe/trusted) states
    F = {"N", "S"}

    # delta (δ): Transition function Q × Σ -> (Q, Security Response)
    DELTA = {
        # From N (Normal)
        ("N", "n"): ("N", "Allow normal access."),
        ("N", "u"): ("M", "Allow with added monitoring checks."),
        ("N", "h"): ("C", "High risk detected; require MFA."),

        # From M (Monitoring)
        ("M", "n"): ("N", "Clean activity confirmed; return to NORMAL."),
        ("M", "u"): ("M", "Unusual activity continues; keep monitoring."),
        ("M", "h"): ("C", "Risk escalated; require MFA challenge."),

        # From C (MFA Challenge)
        ("C", "p"): ("S", "MFA passed; permit monitored restored access."),
        ("C", "f"): ("R", "MFA failed; restrict sensitive actions."),

        # From R (Restricted)
        ("R", "n"): ("R", "Standard view allowed; restrictions remain active."),
        ("R", "c"): ("L", "Continued risk detected; lock account and revoke sessions."),

        # From L (Locked) — explicitly loops on login attempts to block unsafe transitions
        ("L", "n"): ("L", "Blocked: Normal login cannot unlock a LOCKED account."),
        ("L", "u"): ("L", "Blocked: Login denied while LOCKED."),
        ("L", "h"): ("L", "Blocked: High-risk attempt logged while LOCKED."),
        ("L", "r"): ("V", "Verified recovery initiated; enter verification step."),

        # From V (Recovery Verification)
        ("V", "r"): ("V", "Recovery request already in progress."),
        ("V", "x"): ("L", "Verification failed; return account to LOCKED."),
        ("V", "v"): ("S", "Identity verified; revoke old sessions and restore under monitoring."),

        # From S (Restored Monitoring)
        ("S", "n"): ("N", "Monitoring period complete; return to NORMAL."),
        ("S", "u"): ("M", "New unusual activity; move to MONITORING."),
        ("S", "h"): ("L", "High risk during restoration; immediately LOCK account."),
    }

    def __init__(self, current_state: str = None):
        self.current_state = current_state if current_state in self.Q else self.q0

    def is_accepting(self, state: str = None) -> bool:
        """Checks if q ∈ F (account is in a safe/accepting state)."""
        target = state or self.current_state
        return target in self.F

    def delta(self, state: str, symbol: str) -> dict:
        """Executes a single deterministic transition δ(q, a) -> q'."""
        if state not in self.Q:
            raise ValueError(f"Invalid state: {state}")
        if symbol not in self.SIGMA:
            raise ValueError(f"Symbol '{symbol}' not in alphabet Σ")

        key = (state, symbol)
        if key in self.DELTA:
            next_state, response = self.DELTA[key]
            # Lock-state self-loops on login symbols are valid DFA transitions,
            # but flagged as blocked security attempts.
            allowed = not (state == "L" and next_state == "L")
            return {
                "valid_transition": True,
                "allowed": allowed,
                "previous_state": state,
                "previous_label": self.Q[state],
                "symbol": symbol,
                "symbol_meaning": self.SIGMA[symbol],
                "next_state": next_state,
                "next_label": self.Q[next_state],
                "in_accepting_set": self.is_accepting(next_state),
                "response": response,
            }

        # Undefined transition in partial DFA -> reject unsafe transition
        return {
            "valid_transition": False,
            "allowed": False,
            "previous_state": state,
            "previous_label": self.Q[state],
            "symbol": symbol,
            "symbol_meaning": self.SIGMA[symbol],
            "next_state": state,
            "next_label": self.Q[state],
            "in_accepting_set": self.is_accepting(state),
            "response": f"Rejected: δ({state}, '{symbol}') is undefined (unsafe transition blocked).",
        }

    def process_string(self, input_string: str) -> dict:
        """Extended transition function δ̂(q0, w) for testing an entire input string w ∈ Σ*."""
        state = self.q0
        trace = [state]
        for symbol in input_string:
            res = self.delta(state, symbol)
            state = res["next_state"]
            trace.append(state)
        return {
            "input_string": input_string,
            "final_state": state,
            "accepted": self.is_accepting(state),
            "trace": " → ".join(trace),
        }
