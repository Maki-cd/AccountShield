# database.py
"""SQLite persistence for AccountShield FSM state, sessions, and audit logs."""

from contextlib import closing
from datetime import datetime
import os
from pathlib import Path
import sqlite3

BASE_DIR = Path(__file__).resolve().parent
DB_NAME = os.environ.get("ACCOUNTSHIELD_DB_PATH", str(BASE_DIR / "accountshield.db"))
DEFAULT_USER = "test_user"
DEFAULT_PASSPHRASE = "demo1234"
DEFAULT_MFA_CODE = "123456"
DEFAULT_RECOVERY_CODE = "recover123"
SEED_ACCOUNTS = [
    "test_user",
    "juli_student",
    "juan_faculty",
]


def _connect(db_name: str | Path = DB_NAME) -> sqlite3.Connection:
    return sqlite3.connect(str(db_name))


def init_db(db_name: str | Path = DB_NAME) -> None:
    """Initialize tables, migrate schema if needed, and seed default test accounts."""
    if str(db_name) != ":memory:":
        Path(db_name).parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(db_name)) as conn:
        c = conn.cursor()
        c.execute("""
            CREATE TABLE IF NOT EXISTS accounts (
                username TEXT PRIMARY KEY,
                current_state TEXT NOT NULL,
                session_status TEXT NOT NULL DEFAULT 'ACTIVE',
                passphrase TEXT NOT NULL DEFAULT 'demo1234',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                known_device_token TEXT NOT NULL DEFAULT ''
            )
        """)

        # Safely migrate existing databases missing newer columns
        c.execute("PRAGMA table_info(accounts)")
        columns = {row[1] for row in c.fetchall()}
        migrations = {
            "session_status": "TEXT NOT NULL DEFAULT 'ACTIVE'",
            "passphrase": "TEXT NOT NULL DEFAULT 'demo1234'",
            "failed_attempts": "INTEGER NOT NULL DEFAULT 0",
            "known_device_token": "TEXT NOT NULL DEFAULT ''",
        }
        for col_name, col_def in migrations.items():
            if col_name not in columns:
                c.execute(f"ALTER TABLE accounts ADD COLUMN {col_name} {col_def}")

        c.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                previous_state TEXT NOT NULL,
                event TEXT NOT NULL,
                next_state TEXT NOT NULL,
                response TEXT NOT NULL,
                allowed INTEGER NOT NULL
            )
        """)

        for legacy_user in ("alice_student", "bob_faculty"):
            c.execute("DELETE FROM accounts WHERE username = ?", (legacy_user,))
            c.execute("DELETE FROM audit_logs WHERE username = ?", (legacy_user,))

        for username in SEED_ACCOUNTS:
            c.execute(
                """
                INSERT OR IGNORE INTO accounts (username, current_state, session_status, passphrase)
                VALUES (?, 'NORMAL', 'ACTIVE', ?)
                """,
                (username, DEFAULT_PASSPHRASE),
            )

        conn.commit()


def list_accounts(db_name: str | Path = DB_NAME) -> list[dict]:
    """Return all simulated accounts ordered by username."""
    with closing(_connect(db_name)) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT username, current_state, session_status FROM accounts ORDER BY username ASC")
        return [dict(row) for row in c.fetchall()]


def get_account(username: str, db_name: str | Path = DB_NAME) -> dict | None:
    """Return public account record for username, or None if not found."""
    with closing(_connect(db_name)) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute(
            "SELECT username, current_state, session_status FROM accounts WHERE username = ?",
            (username,),
        )
        row = c.fetchone()
        return dict(row) if row else None


def get_auth_account(username: str, db_name: str | Path = DB_NAME) -> dict | None:
    """Return mock authentication and FSM account fields for backend login evaluation."""
    with closing(_connect(db_name)) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute(
            """
            SELECT username, current_state, session_status, passphrase, failed_attempts, known_device_token
            FROM accounts WHERE username = ?
            """,
            (username,),
        )
        row = c.fetchone()
        return dict(row) if row else None


def create_test_account(
    username: str,
    passphrase: str = DEFAULT_PASSPHRASE,
    db_name: str | Path = DB_NAME,
) -> dict:
    """Create a new local mock test account in NORMAL / ACTIVE state."""
    clean_user = username.strip()
    if not clean_user:
        raise ValueError("Username cannot be empty.")
    with closing(_connect(db_name)) as conn:
        c = conn.cursor()
        c.execute("SELECT 1 FROM accounts WHERE username = ?", (clean_user,))
        if c.fetchone() is not None:
            raise FileExistsError(f"Test account '{clean_user}' already exists.")
        c.execute(
            """
            INSERT INTO accounts (username, current_state, session_status, passphrase, failed_attempts, known_device_token)
            VALUES (?, 'NORMAL', 'ACTIVE', ?, 0, '')
            """,
            (clean_user, passphrase),
        )
        conn.commit()
    return get_account(clean_user, db_name=db_name)


def update_login_tracking(
    username: str,
    failed_attempts: int | None = None,
    known_device_token: str | None = None,
    db_name: str | Path = DB_NAME,
) -> None:
    """Update mock login tracking metadata (failure count and recognized local device token)."""
    with closing(_connect(db_name)) as conn:
        c = conn.cursor()
        if failed_attempts is not None:
            c.execute(
                "UPDATE accounts SET failed_attempts = ? WHERE username = ?",
                (failed_attempts, username),
            )
        if known_device_token is not None:
            c.execute(
                "UPDATE accounts SET known_device_token = ? WHERE username = ?",
                (known_device_token, username),
            )
        conn.commit()


def update_state_and_log(username: str, result: dict, db_name: str | Path = DB_NAME) -> None:
    """Persist state/session changes (when allowed) and record the transition in audit_logs."""
    with closing(_connect(db_name)) as conn:
        c = conn.cursor()
        if result["allowed"]:
            session_status = result.get("session_status", "ACTIVE")
            if result["next_state"] == "NORMAL":
                c.execute(
                    "UPDATE accounts SET current_state = ?, session_status = ?, failed_attempts = 0 WHERE username = ?",
                    (result["next_state"], session_status, username),
                )
            else:
                c.execute(
                    "UPDATE accounts SET current_state = ?, session_status = ? WHERE username = ?",
                    (result["next_state"], session_status, username),
                )
        c.execute(
            """
            INSERT INTO audit_logs (timestamp, username, previous_state, event, next_state, response, allowed)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                username,
                result["previous_state"],
                result["event"],
                result["next_state"],
                result["response"],
                1 if result["allowed"] else 0,
            ),
        )
        conn.commit()


def get_audit_logs(username: str, db_name: str | Path = DB_NAME) -> list[dict]:
    """Return audit log entries for username, newest first."""
    with closing(_connect(db_name)) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute(
            "SELECT * FROM audit_logs WHERE username = ? ORDER BY id DESC",
            (username,),
        )
        return [dict(row) for row in c.fetchall()]


def clear_audit_logs(username: str | None = None, db_name: str | Path = DB_NAME) -> int:
    """Delete audit log entries for username (or all accounts if None) without altering state."""
    with closing(_connect(db_name)) as conn:
        c = conn.cursor()
        if username is None:
            c.execute("DELETE FROM audit_logs")
        else:
            c.execute("DELETE FROM audit_logs WHERE username = ?", (username,))
        deleted_count = c.rowcount
        conn.commit()
        return deleted_count


def reset_account(username: str, db_name: str | Path = DB_NAME) -> None:
    """Reset account to NORMAL / ACTIVE, clear login tracking, and clear its audit logs."""
    with closing(_connect(db_name)) as conn:
        c = conn.cursor()
        c.execute(
            """
            UPDATE accounts
            SET current_state = 'NORMAL', session_status = 'ACTIVE', failed_attempts = 0, known_device_token = ''
            WHERE username = ?
            """,
            (username,),
        )
        c.execute("DELETE FROM audit_logs WHERE username = ?", (username,))
        conn.commit()
