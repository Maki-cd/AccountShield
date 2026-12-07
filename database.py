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
            current_state TEXT NOT NULL,
            input_tape TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL,
            is_logged_in INTEGER NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            username TEXT NOT NULL,
            action_desc TEXT NOT NULL,
            symbol TEXT NOT NULL,
            previous_state TEXT NOT NULL,
            next_state TEXT NOT NULL,
            response TEXT NOT NULL,
            allowed INTEGER NOT NULL
        )
    """)
    c.execute("""
        INSERT OR IGNORE INTO accounts (username, current_state, input_tape, failed_attempts, is_logged_in)
        VALUES ('test_user', 'N', '', 0, 0)
    """)
    conn.commit()
    conn.close()

def get_account(username: str) -> dict:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM accounts WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()
    return dict(row)

def save_transition(username: str, action_desc: str, result: dict, failed_attempts: int, is_logged_in: int):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("SELECT input_tape FROM accounts WHERE username = ?", (username,))
    tape = c.fetchone()[0]
    new_tape = (tape + " " + result["symbol"]).strip()

    c.execute("""
        UPDATE accounts
        SET current_state = ?, input_tape = ?, failed_attempts = ?, is_logged_in = ?
        WHERE username = ?
    """, (result["next_state"], new_tape, failed_attempts, is_logged_in, username))

    c.execute("""
        INSERT INTO audit_logs (timestamp, username, action_desc, symbol, previous_state, next_state, response, allowed)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%H:%M:%S"),
        username,
        action_desc,
        result["symbol"],
        result["previous_state"],
        result["next_state"],
        result["response"],
        1 if result["allowed"] else 0,
    ))
    conn.commit()
    conn.close()

def get_logs(username: str) -> list:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM audit_logs WHERE username = ? ORDER BY id DESC", (username,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows

def reset_account(username: str):
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("""
        UPDATE accounts
        SET current_state = 'N', input_tape = '', failed_attempts = 0, is_logged_in = 0
        WHERE username = ?
    """, (username,))
    c.execute("DELETE FROM audit_logs WHERE username = ?", (username,))
    conn.commit()
    conn.close()
