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
                session_status TEXT NOT NULL DEFAULT 'ACTIVE'
            )
        """)

        # Safely migrate existing databases that lack session_status
        c.execute("PRAGMA table_info(accounts)")
        columns = {row[1] for row in c.fetchall()}
        if "session_status" not in columns:
            c.execute("ALTER TABLE accounts ADD COLUMN session_status TEXT NOT NULL DEFAULT 'ACTIVE'")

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

        for username in SEED_ACCOUNTS:
            c.execute(
                "INSERT OR IGNORE INTO accounts (username, current_state, session_status) VALUES (?, 'NORMAL', 'ACTIVE')",
                (username,),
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
    """Return account record for username, or None if not found."""
    with closing(_connect(db_name)) as conn:
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute(
            "SELECT username, current_state, session_status FROM accounts WHERE username = ?",
            (username,),
        )
        row = c.fetchone()
        return dict(row) if row else None


def update_state_and_log(username: str, result: dict, db_name: str | Path = DB_NAME) -> None:
    """Persist state/session changes (when allowed) and record the transition in audit_logs."""
    with closing(_connect(db_name)) as conn:
        c = conn.cursor()
        if result["allowed"]:
            session_status = result.get("session_status", "ACTIVE")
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
    """Reset account to NORMAL / ACTIVE and clear its audit logs."""
    with closing(_connect(db_name)) as conn:
        c = conn.cursor()
        c.execute(
            "UPDATE accounts SET current_state = 'NORMAL', session_status = 'ACTIVE' WHERE username = ?",
            (username,),
        )
        c.execute("DELETE FROM audit_logs WHERE username = ?", (username,))
        conn.commit()
