"""Automated test suite for AccountShield FSM (Section V.E scenarios & API validation)."""

import os
from pathlib import Path
import tempfile
import unittest

import database as db
from app import create_app
from fsm import process_event


class AccountShieldTestCase(unittest.TestCase):
    """Integration and FSM tests covering all proposal scenarios."""

    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.app = create_app(db_name=self.db_path)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def _post_event(self, event, username="test_user"):
        return self.client.post("/api/event", json={"username": username, "event": event})

    def test_scenario_1_new_legitimate_device(self):
        """Scenario 1: Access from a new but legitimate device returns to NORMAL."""
        res = self._post_event("new_device")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["state"], "MONITORING")
        self.assertTrue(data["result"]["allowed"])

        res = self._post_event("normal_login")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["state"], "NORMAL")

    def test_scenario_2_repeated_failed_login_attempts(self):
        """Scenario 2: Repeated failed logins escalate via Validate & Classify."""
        # First unusual/failed attempt moves NORMAL -> MONITORING
        res1 = self.client.post(
            "/api/classify-event",
            json={"username": "test_user", "login_result": "failed", "failed_attempts": 1},
        )
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(res1.get_json()["classified_event"], "new_device")
        self.assertEqual(res1.get_json()["state"], "MONITORING")

        # Repeated failures (>=3) classify as risk_increases -> MFA_CHALLENGE
        res2 = self.client.post(
            "/api/classify-event",
            json={"username": "test_user", "login_result": "failed", "failed_attempts": 3},
        )
        self.assertEqual(res2.status_code, 200)
        self.assertEqual(res2.get_json()["classified_event"], "risk_increases")
        self.assertEqual(res2.get_json()["state"], "MFA_CHALLENGE")

    def test_scenario_3_failed_mfa_lockout_and_failed_recovery(self):
        """Scenario 3: Failed MFA -> RESTRICTED -> LOCKED, plus verification_failed."""
        self._post_event("new_device")
        self._post_event("risk_increases")

        res_fail = self._post_event("mfa_failed")
        self.assertEqual(res_fail.get_json()["state"], "RESTRICTED")
        self.assertFalse(res_fail.get_json()["sensitive_actions_allowed"])

        # Sensitive action must be blocked while RESTRICTED
        action_res = self.client.post(
            "/api/check-action",
            json={"username": "test_user", "action": "change_password"},
        )
        self.assertEqual(action_res.status_code, 200)
        self.assertFalse(action_res.get_json()["allowed"])

        res_lock = self._post_event("continued_activity")
        lock_data = res_lock.get_json()
        self.assertEqual(lock_data["state"], "LOCKED")
        self.assertEqual(lock_data["session_status"], "REVOKED")

        # Begin recovery, then fail verification -> back to LOCKED
        self.assertEqual(self._post_event("verified_recovery").get_json()["state"], "RECOVERY")
        res_vfail = self._post_event("verification_failed")
        self.assertEqual(res_vfail.status_code, 200)
        self.assertEqual(res_vfail.get_json()["state"], "LOCKED")
        self.assertEqual(res_vfail.get_json()["session_status"], "REVOKED")

    def test_scenario_4_successful_account_recovery_and_restoration(self):
        """Scenario 4: LOCKED -> RECOVERY -> RESTORED_MONITORING -> NORMAL."""
        for ev in ["new_device", "risk_increases", "mfa_failed", "continued_activity"]:
            self._post_event(ev)

        self.assertEqual(self._post_event("verified_recovery").get_json()["state"], "RECOVERY")

        res_pass = self._post_event("verification_passed")
        pass_data = res_pass.get_json()
        self.assertEqual(pass_data["state"], "RESTORED_MONITORING")
        self.assertEqual(pass_data["session_status"], "REVOKED")

        res_done = self._post_event("monitoring_complete")
        done_data = res_done.get_json()
        self.assertEqual(done_data["state"], "NORMAL")
        self.assertEqual(done_data["session_status"], "ACTIVE")

    def test_scenario_5_unsafe_transitions_and_invalid_payloads(self):
        """Scenario 5: Unsafe transitions blocked; malformed/unknown inputs return 400."""
        for ev in ["new_device", "risk_increases", "mfa_failed", "continued_activity"]:
            self._post_event(ev)

        # Unsafe transition: normal_login while LOCKED must be blocked
        res_unsafe = self._post_event("normal_login")
        self.assertEqual(res_unsafe.status_code, 200)
        unsafe_data = res_unsafe.get_json()
        self.assertFalse(unsafe_data["result"]["allowed"])
        self.assertEqual(unsafe_data["state"], "LOCKED")

        logs_before = len(db.get_audit_logs("test_user", db_name=self.db_path))

        # Missing / None JSON body
        res_empty = self.client.post("/api/event", data="not json", content_type="application/json")
        self.assertEqual(res_empty.status_code, 400)

        # Unknown event not in FSM alphabet
        res_unknown = self._post_event("hack_system")
        self.assertEqual(res_unknown.status_code, 400)
        self.assertIn("Invalid event", res_unknown.get_json()["error"])

        # Unknown account
        res_user = self._post_event("normal_login", username="nonexistent_user")
        self.assertEqual(res_user.status_code, 404)

        # Invalid payloads must not pollute audit_logs
        logs_after = len(db.get_audit_logs("test_user", db_name=self.db_path))
        self.assertEqual(logs_before, logs_after)

        # Direct FSM guard check
        with self.assertRaises(ValueError):
            process_event("NORMAL", "invalid_symbol")

        # Reset with malformed JSON returns 400; empty body resets default user
        res_bad_reset = self.client.post("/api/reset", data="bad json", content_type="application/json")
        self.assertEqual(res_bad_reset.status_code, 400)
        res_empty_reset = self.client.post("/api/reset")
        self.assertEqual(res_empty_reset.status_code, 200)
        self.assertEqual(res_empty_reset.get_json()["state"], "NORMAL")

        # Invalid user_report type in classify-event returns 400
        res_bad_report = self.client.post(
            "/api/classify-event",
            json={"username": "test_user", "user_report": "yes"},
        )
        self.assertEqual(res_bad_report.status_code, 400)

    def test_fsm_metadata_accounts_and_user_report(self):
        """Verify /api/fsm, /api/accounts, and user_report escalation."""
        fsm_res = self.client.get("/api/fsm")
        self.assertEqual(fsm_res.status_code, 200)
        fsm_data = fsm_res.get_json()
        self.assertEqual(len(fsm_data["states"]), 7)
        self.assertEqual(len(fsm_data["events"]), 10)
        self.assertEqual(len(fsm_data["transitions"]), 15)
        self.assertEqual(fsm_data["accepting_states"], ["NORMAL", "RESTORED_MONITORING"])

        acc_res = self.client.get("/api/accounts")
        self.assertEqual(acc_res.status_code, 200)
        usernames = [a["username"] for a in acc_res.get_json()["accounts"]]
        self.assertEqual(usernames, ["juan_faculty", "juli_student", "test_user"])

        self._post_event("new_device")
        report_res = self.client.post(
            "/api/classify-event",
            json={"username": "test_user", "user_report": True},
        )
        self.assertEqual(report_res.status_code, 200)
        self.assertEqual(report_res.get_json()["classified_event"], "risk_increases")
        self.assertEqual(report_res.get_json()["state"], "MFA_CHALLENGE")

    def test_delete_audit_history_preserves_fsm_state(self):
        """Clearing audit history deletes logs without changing FSM state or other accounts."""
        self._post_event("new_device", username="test_user")
        self._post_event("risk_increases", username="test_user")
        self._post_event("new_device", username="juli_student")

        # Clear only test_user's audit logs
        clear_res = self.client.delete(
            "/api/audit-logs/clear",
            json={"username": "test_user"},
        )
        self.assertEqual(clear_res.status_code, 200)
        clear_data = clear_res.get_json()
        self.assertEqual(clear_data["deleted_count"], 2)
        self.assertEqual(clear_data["logs"], [])
        self.assertEqual(clear_data["state"], "MFA_CHALLENGE")
        self.assertFalse(clear_data["cleared_all"])

        # juli_student's state and logs remain intact
        juli_status = self.client.get("/api/status?username=juli_student").get_json()
        self.assertEqual(juli_status["state"], "MONITORING")
        self.assertEqual(len(juli_status["logs"]), 1)

        # Clear all accounts' logs while preserving states
        clear_all_res = self.client.post("/api/audit-logs/clear", json={"all": True})
        self.assertEqual(clear_all_res.status_code, 200)
        self.assertEqual(clear_all_res.get_json()["deleted_count"], 1)
        self.assertTrue(clear_all_res.get_json()["cleared_all"])
        juli_after = self.client.get("/api/status?username=juli_student").get_json()
        self.assertEqual(juli_after["state"], "MONITORING")
        self.assertEqual(juli_after["logs"], [])

        # Error handling for unknown user, non-boolean 'all', and malformed JSON
        self.assertEqual(
            self.client.delete("/api/audit-logs/clear", json={"username": "unknown_user"}).status_code,
            404,
        )
        self.assertEqual(
            self.client.delete("/api/audit-logs/clear", json={"all": "yes"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.delete("/api/audit-logs/clear", data="bad json", content_type="application/json").status_code,
            400,
        )

    def test_portable_database_path_resolution(self):
        """Default DB path resolves relative to project root, not working directory."""
        project_root = Path(__file__).resolve().parent.parent
        self.assertEqual(Path(db.DB_NAME).resolve(), (project_root / "accountshield.db").resolve())

    def test_slice_1_pure_account_login_page(self):
        """Slice 1: /login renders a pure Account Login card without embedded simulator controls."""
        res = self.client.get("/login")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        for expected in [
            "Account Login",
            "Username or test email",
            "Password",
            "Log in",
            "Forgot password?",
            "Switch / Create test account",
            "saveLoginPageState",
            "sessionStorage",
            "notifyParent",
        ]:
            self.assertIn(expected, html)
        self.assertNotIn("Go Back", html)
        self.assertNotIn("Different Location", html)

        dash_html = self.client.get("/").get_data(as_text=True)
        self.assertIn('id="loginDrawer"', dash_html)
        self.assertIn("toggleLoginDrawer()", dash_html)

        for excluded in [
            "Show All Buttons",
            "Validate &amp; Classify Simulator",
            "Event Trigger Buttons",
            "Live FSM State Diagram",
            "FSM Transition Table",
        ]:
            self.assertNotIn(excluded, html)

    def test_slice_1_backend_login_monitoring_and_account_creation(self):
        """Slice 1: Standard login, new-device monitoring, restored completion, and account creation."""
        # Create a new mock test account
        create_res = self.client.post(
            "/api/auth/accounts",
            json={"username": "slice1_user", "password": "pass1234"},
        )
        self.assertEqual(create_res.status_code, 201)

        # Verify GET /api/auth/accounts returns seeded accounts & mock passphrases (without alice/bob)
        accts_res = self.client.get("/api/auth/accounts").get_json()
        self.assertEqual(accts_res["accounts"], ["juan_faculty", "juli_student", "slice1_user", "test_user"])
        self.assertEqual(accts_res["passphrases"]["juli_student"], db.DEFAULT_PASSPHRASE)
        self.assertEqual(accts_res["passphrases"]["slice1_user"], "pass1234")

        # Duplicate creation returns 409
        dup_res = self.client.post(
            "/api/auth/accounts",
            json={"username": "slice1_user", "password": "pass1234"},
        )
        self.assertEqual(dup_res.status_code, 409)

        # First sign-in from unrecognized device moves NORMAL -> MONITORING
        login1 = self.client.post(
            "/api/auth/login",
            json={"username": "slice1_user", "password": "pass1234"},
        )
        self.assertEqual(login1.status_code, 200)
        self.assertEqual(login1.get_json()["next_step"], "signed_in")
        self.assertIn("new device", login1.get_json()["message"])
        self.assertEqual(db.get_account("slice1_user", db_name=self.db_path)["current_state"], "MONITORING")

        # Second sign-in from the same recognized browser cookie moves MONITORING -> NORMAL
        login2 = self.client.post(
            "/api/auth/login",
            json={"username": "slice1_user", "password": "pass1234"},
        )
        self.assertEqual(login2.status_code, 200)
        self.assertEqual(login2.get_json()["message"], "Signed in as slice1_user.")
        self.assertEqual(db.get_account("slice1_user", db_name=self.db_path)["current_state"], "NORMAL")

        # Login with different_location=True from recognized device triggers MONITORING (new_device)
        diff_loc = self.client.post(
            "/api/auth/login",
            json={"username": "slice1_user", "password": "pass1234", "different_location": True},
        )
        self.assertEqual(diff_loc.status_code, 200)
        self.assertIn("different location", diff_loc.get_json()["message"])
        self.assertEqual(db.get_account("slice1_user", db_name=self.db_path)["current_state"], "MONITORING")

        # Subsequent login with different_location=False returns MONITORING -> NORMAL
        norm_loc = self.client.post(
            "/api/auth/login",
            json={"username": "slice1_user", "password": "pass1234", "different_location": False},
        )
        self.assertEqual(norm_loc.status_code, 200)
        self.assertEqual(db.get_account("slice1_user", db_name=self.db_path)["current_state"], "NORMAL")

        # Settings: device_status='new' triggers MONITORING; user_report=True in MONITORING triggers MFA_CHALLENGE
        new_dev = self.client.post(
            "/api/auth/login",
            json={"username": "slice1_user", "password": "pass1234", "device_status": "new"},
        )
        self.assertEqual(new_dev.status_code, 200)
        self.assertEqual(db.get_account("slice1_user", db_name=self.db_path)["current_state"], "MONITORING")

        rep = self.client.post(
            "/api/auth/login",
            json={"username": "slice1_user", "password": "pass1234", "user_report": True},
        )
        self.assertEqual(rep.status_code, 403)
        self.assertEqual(rep.get_json()["next_step"], "mfa")
        self.assertEqual(db.get_account("slice1_user", db_name=self.db_path)["current_state"], "MFA_CHALLENGE")

        # Pass MFA back to MONITORING -> NORMAL before checking RESTORED_MONITORING
        self.client.post("/api/auth/verify-mfa", json={"username": "slice1_user", "code": db.DEFAULT_MFA_CODE})
        self.client.post("/api/auth/login", json={"username": "slice1_user", "password": "pass1234"})

        # Clean sign-in from recognized device in RESTORED_MONITORING completes monitoring -> NORMAL
        for ev in ["new_device", "risk_increases", "mfa_failed", "continued_activity", "verified_recovery", "verification_passed"]:
            self._post_event(ev, username="slice1_user")
        self.assertEqual(db.get_account("slice1_user", db_name=self.db_path)["current_state"], "RESTORED_MONITORING")

        login3 = self.client.post(
            "/api/auth/login",
            json={"username": "slice1_user", "password": "pass1234"},
        )
        self.assertEqual(login3.status_code, 200)
        self.assertEqual(db.get_account("slice1_user", db_name=self.db_path)["current_state"], "NORMAL")

    def test_slice_2_mfa_challenge_restriction_and_lockout(self):
        """Slice 2: Failed attempts escalate to MFA, failed MFA restricts, continued failure locks."""
        html = self.client.get("/login").get_data(as_text=True)
        self.assertIn('id="mfaInput"', html)
        self.assertIn("MFA verification code", html)

        # 1st wrong password moves NORMAL -> MONITORING (2 attempts remaining)
        r1 = self.client.post("/api/auth/login", json={"username": "juli_student", "password": "wrong"})
        self.assertEqual(r1.status_code, 401)
        self.assertIn("2 attempts remaining", r1.get_json()["message"])
        self.assertEqual(db.get_account("juli_student", db_name=self.db_path)["current_state"], "MONITORING")

        # 2nd wrong password stays in MONITORING (1 attempt remaining)
        r2 = self.client.post("/api/auth/login", json={"username": "juli_student", "password": "wrong"})
        self.assertEqual(r2.status_code, 401)
        self.assertIn("1 attempt remaining", r2.get_json()["message"])
        self.assertEqual(r2.get_json()["next_step"], "none")
        self.assertEqual(db.get_account("juli_student", db_name=self.db_path)["current_state"], "MONITORING")

        # 3rd wrong password escalates MONITORING -> MFA_CHALLENGE
        r3 = self.client.post("/api/auth/login", json={"username": "juli_student", "password": "wrong"})
        self.assertEqual(r3.status_code, 401)
        self.assertEqual(r3.get_json()["next_step"], "mfa")
        self.assertEqual(db.get_account("juli_student", db_name=self.db_path)["current_state"], "MFA_CHALLENGE")

        # Login with correct password is blocked until MFA passes
        blocked_mfa = self.client.post("/api/auth/login", json={"username": "juli_student", "password": db.DEFAULT_PASSPHRASE})
        self.assertEqual(blocked_mfa.status_code, 403)
        self.assertEqual(blocked_mfa.get_json()["next_step"], "mfa")

        # Passing MFA moves MFA_CHALLENGE -> MONITORING
        pass_mfa = self.client.post("/api/auth/verify-mfa", json={"username": "juli_student", "code": db.DEFAULT_MFA_CODE})
        self.assertEqual(pass_mfa.status_code, 200)
        self.assertEqual(pass_mfa.get_json()["next_step"], "signed_in")
        self.assertEqual(db.get_account("juli_student", db_name=self.db_path)["current_state"], "MONITORING")

        # Escalate back to MFA_CHALLENGE (3 failed attempts), then fail MFA -> RESTRICTED
        for _ in range(3):
            self.client.post("/api/auth/login", json={"username": "juli_student", "password": "wrong"})
        self.assertEqual(db.get_account("juli_student", db_name=self.db_path)["current_state"], "MFA_CHALLENGE")

        fail_mfa = self.client.post("/api/auth/verify-mfa", json={"username": "juli_student", "code": "000000"})
        self.assertEqual(fail_mfa.status_code, 401)
        self.assertEqual(db.get_account("juli_student", db_name=self.db_path)["current_state"], "RESTRICTED")

        # Another wrong password while RESTRICTED locks the account -> LOCKED (REVOKED)
        lock_res = self.client.post("/api/auth/login", json={"username": "juli_student", "password": "wrong"})
        self.assertEqual(lock_res.status_code, 403)
        self.assertEqual(lock_res.get_json()["next_step"], "recovery")
        acct = db.get_account("juli_student", db_name=self.db_path)
        self.assertEqual(acct["current_state"], "LOCKED")
        self.assertEqual(acct["session_status"], "REVOKED")

        # Valid password cannot bypass LOCKED
        bypass = self.client.post("/api/auth/login", json={"username": "juli_student", "password": db.DEFAULT_PASSPHRASE})
        self.assertEqual(bypass.status_code, 403)
        self.assertEqual(bypass.get_json()["next_step"], "recovery")
        self.assertEqual(db.get_account("juli_student", db_name=self.db_path)["current_state"], "LOCKED")

    def test_slice_3_backend_recovery_and_full_cycle(self):
        """Slice 3: Recovery failure/success, restored monitoring completion, and re-escalation."""
        html = self.client.get("/login").get_data(as_text=True)
        self.assertIn('id="recoveryInput"', html)
        self.assertIn("Recovery verification code", html)

        # Recovery is rejected when account is not LOCKED
        not_locked = self.client.post("/api/auth/recover", json={"username": "juan_faculty"})
        self.assertEqual(not_locked.status_code, 400)
        self.assertEqual(db.get_account("juan_faculty", db_name=self.db_path)["current_state"], "NORMAL")

        # Drive juan_faculty to LOCKED via 3 failed logins + failed MFA + continued failure
        for _ in range(3):
            self.client.post("/api/auth/login", json={"username": "juan_faculty", "password": "wrong"})
        self.client.post("/api/auth/verify-mfa", json={"username": "juan_faculty", "code": "000000"})
        self.client.post("/api/auth/login", json={"username": "juan_faculty", "password": "wrong"})
        self.assertEqual(db.get_account("juan_faculty", db_name=self.db_path)["current_state"], "LOCKED")

        # Start recovery -> RECOVERY
        rec_start = self.client.post("/api/auth/recover", json={"username": "juan_faculty"})
        self.assertEqual(rec_start.status_code, 200)
        self.assertEqual(rec_start.get_json()["next_step"], "recovery_code")
        self.assertEqual(db.get_account("juan_faculty", db_name=self.db_path)["current_state"], "RECOVERY")

        # Failed recovery code falls back -> LOCKED
        rec_fail = self.client.post(
            "/api/auth/verify-recovery",
            json={"username": "juan_faculty", "code": "wrong_code"},
        )
        self.assertEqual(rec_fail.status_code, 401)
        self.assertEqual(rec_fail.get_json()["next_step"], "recovery")
        self.assertEqual(db.get_account("juan_faculty", db_name=self.db_path)["current_state"], "LOCKED")

        # Restart recovery and submit valid code -> RESTORED_MONITORING (REVOKED)
        self.assertEqual(
            self.client.post("/api/auth/recover", json={"username": "juan_faculty"}).status_code,
            200,
        )
        rec_pass = self.client.post(
            "/api/auth/verify-recovery",
            json={"username": "juan_faculty", "code": db.DEFAULT_RECOVERY_CODE},
        )
        self.assertEqual(rec_pass.status_code, 200)
        acct_restored = db.get_account("juan_faculty", db_name=self.db_path)
        self.assertEqual(acct_restored["current_state"], "RESTORED_MONITORING")
        self.assertEqual(acct_restored["session_status"], "REVOKED")

        # Wrong password during RESTORED_MONITORING re-locks via risk_increases -> LOCKED
        relock = self.client.post("/api/auth/login", json={"username": "juan_faculty", "password": "wrong"})
        self.assertEqual(relock.status_code, 403)
        self.assertEqual(db.get_account("juan_faculty", db_name=self.db_path)["current_state"], "LOCKED")

        # Recover again and sign in cleanly from recognized browser cookie -> NORMAL (ACTIVE)
        self.client.post("/api/auth/recover", json={"username": "juan_faculty"})
        self.client.post(
            "/api/auth/verify-recovery",
            json={"username": "juan_faculty", "code": db.DEFAULT_RECOVERY_CODE},
        )
        clean_login = self.client.post(
            "/api/auth/login",
            json={"username": "juan_faculty", "password": db.DEFAULT_PASSPHRASE},
        )
        self.assertEqual(clean_login.status_code, 200)
        self.assertEqual(clean_login.get_json()["next_step"], "signed_in")
        acct_final = db.get_account("juan_faculty", db_name=self.db_path)
        self.assertEqual(acct_final["current_state"], "NORMAL")
        self.assertEqual(acct_final["session_status"], "ACTIVE")

    def test_multi_account_isolation_and_ui_elements(self):
        """Multi-account state isolation and required UI elements in index.html."""
        self._post_event("new_device", username="juli_student")
        juli_state = self.client.get("/api/status?username=juli_student").get_json()["state"]
        test_state = self.client.get("/api/status?username=test_user").get_json()["state"]
        self.assertEqual(juli_state, "MONITORING")
        self.assertEqual(test_state, "NORMAL")

        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        for marker in [
            "verification_failed",
            "Live FSM State Diagram",
            "FSM Transition Table",
            "User Actions",
            "Administrator / Security Controls",
            "Account Login Simulation Settings",
            "Delete History",
            "No audit log entries yet.",
            "Show All Buttons",
            'id="showAllButtons"',
        ]:
            self.assertIn(marker, html)
        self.assertNotIn('id="showAllButtons" checked', html)


if __name__ == "__main__":
    unittest.main()
