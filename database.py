from contextlib import contextmanager
import hashlib
import hmac
import os
import sqlite3
from datetime import datetime, timezone

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "passwords.db")
PBKDF2_ITERATIONS = 100_000


@contextmanager
def get_connection(db_path: str = DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: str = DB_PATH) -> None:
    """Create the password_history table if it does not already exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS password_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    if salt is None:
        salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return salt.hex(), derived.hex()


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    """Verify a plaintext password against a stored salt and PBKDF2 hash."""
    salt = bytes.fromhex(salt_hex)
    _, computed_hash = hash_password(password, salt)
    return hmac.compare_digest(computed_hash, expected_hash_hex)


def is_password_reused(password: str, username: str = "default", db_path: str = DB_PATH) -> bool:
    """Check whether the given password matches any previous password for this user."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT salt, password_hash FROM password_history WHERE username = ?",
            (username,),
        ).fetchall()

    for row in rows:
        if verify_password(password, row["salt"], row["password_hash"]):
            return True
    return False


def save_password(password: str, username: str = "default", db_path: str = DB_PATH) -> dict:
    """Save a salted password hash if it has not been used before by this user."""
    if is_password_reused(password, username, db_path):
        return {
            "saved": False,
            "message": f"Password reuse detected for '{username}'. Choose a password you haven't used before.",
        }

    salt_hex, hash_hex = hash_password(password)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO password_history (username, salt, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (username, salt_hex, hash_hex, timestamp),
        )
        conn.commit()

    return {
        "saved": True,
        "message": f"Password hashed with PBKDF2-HMAC-SHA256 and saved for '{username}'.",
    }


def get_history(username: str | None = None, db_path: str = DB_PATH) -> list[dict]:
    """Return stored password history metadata (never plaintext passwords)."""
    with get_connection(db_path) as conn:
        if username:
            rows = conn.execute(
                """
                SELECT id, username, salt, password_hash, created_at
                FROM password_history
                WHERE username = ?
                ORDER BY id DESC
                LIMIT 20
                """,
                (username,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, username, salt, password_hash, created_at
                FROM password_history
                ORDER BY id DESC
                LIMIT 20
                """
            ).fetchall()

    return [
        {
            "id": row["id"],
            "username": row["username"],
            "salt_preview": row["salt"][:12] + "...",
            "hash_preview": row["password_hash"][:16] + "...",
            "created_at": row["created_at"],
        }
        for row in rows
    ]
