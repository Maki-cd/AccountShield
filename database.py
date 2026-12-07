# database.py
import sqlite3
from datetime import datetime

DB_NAME = "accountshield.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS accounts (
            username TEXT PRIMARY KEY,
            current_state TEXT NOT NULL
        )
    """)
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
    # Seed a default test account
    c.execute("INSERT OR IGNORE INTO accounts (username, current_state) VALUES ('test_user', 'NORMAL')")
    conn.commit()
    conn.close()

def get_account_state(username: str) -> str:
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("SELECT current_state FROM accounts WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()
    return row[0] if row else None

def update_state_and_log(username: str, result: dict):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    if result["allowed"]:
        c.execute(
            "UPDATE accounts SET current_state = ? WHERE username = ?",
            (result["next_state"], username)
        )
    c.execute("""
        INSERT INTO audit_logs (timestamp, username, previous_state, event, next_state, response, allowed)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        username,
        result["previous_state"],
        result["event"],
        result["next_state"],
        result["response"],
        1 if result["allowed"] else 0
    ))
    conn.commit()
    conn.close()
def get_audit_logs(username: str) -> list:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute(
        "SELECT * FROM audit_logs WHERE username = ? ORDER BY id DESC",
        (username,)
    )
    rows = [dict(row) for row in c.fetchall()]
    conn.close()
    return rows

def reset_account(username: str):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("UPDATE accounts SET current_state = 'NORMAL' WHERE username = ?", (username,))
    c.execute("DELETE FROM audit_logs WHERE username = ?", (username,))
    conn.commit()
    conn.close()