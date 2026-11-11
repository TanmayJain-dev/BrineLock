"""
Agent-Sentinel: User Authentication & API Key Store

Provides persistent SQLite-backed user authentication, PBKDF2 password hashing,
session management, and scoped API key issuance for multi-tenant cloud deployments.
"""

from __future__ import annotations
import hashlib
import hmac
import os
import sqlite3
import time
import uuid
from dataclasses import dataclass, asdict
from typing import Optional


@dataclass
class UserAccount:
    id: int
    email: str
    plan: str
    created_at: float

    def to_dict(self) -> dict:
        return asdict(self)


class AuthStore:
    """
    Persistent SQLite store for users, sessions, and API keys.
    """

    def __init__(self, db_path: Optional[str] = None):
        if not db_path and not os.environ.get("SENTINEL_AUTH_DB"):
            if os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
                raw_path = "/tmp/sentinel_users.db"
            else:
                raw_path = "sentinel_users.db"
        else:
            raw_path = db_path or os.environ.get("SENTINEL_AUTH_DB", "sentinel_users.db")
        self.db_path = os.path.abspath(raw_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        conn = self._get_conn()
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                plan TEXT DEFAULT 'free',
                created_at REAL NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                key TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                label TEXT DEFAULT 'default',
                created_at REAL NOT NULL,
                last_used_at REAL,
                is_active INTEGER DEFAULT 1,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at REAL NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        conn.commit()
        conn.close()

    def _hash_password(self, password: str, salt: bytes) -> str:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000).hex()

    def register_user(self, email: str, password: str, plan: str = "free") -> UserAccount:
        email = email.strip().lower()
        if not email or "@" not in email:
            raise ValueError("Invalid email address format")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters")

        salt = os.urandom(16)
        pwd_hash = self._hash_password(password, salt)
        now = time.time()

        conn = self._get_conn()
        cur = conn.cursor()
        try:
            cur.execute("""
                INSERT INTO users (email, password_hash, salt, plan, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (email, pwd_hash, salt.hex(), plan, now))
            user_id = cur.lastrowid

            # Create default API key and commit
            key = f"sentinel_live_{uuid.uuid4().hex}"
            cur.execute("""
                INSERT INTO api_keys (key, user_id, label, created_at, is_active)
                VALUES (?, ?, 'Default Key', ?, 1)
            """, (key, user_id, now))

            conn.commit()
            return UserAccount(id=user_id, email=email, plan=plan, created_at=now)
        except sqlite3.IntegrityError:
            raise ValueError(f"User with email '{email}' already exists")
        finally:
            conn.close()

    def authenticate_user(self, email: str, password: str) -> Optional[UserAccount]:
        email = email.strip().lower()
        conn = self._get_conn()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE email = ?", (email,))
        row = cur.fetchone()
        conn.close()

        if not row:
            return None

        salt = bytes.fromhex(row["salt"])
        expected_hash = self._hash_password(password, salt)
        if hmac.compare_digest(expected_hash, row["password_hash"]):
            return UserAccount(
                id=row["id"],
                email=row["email"],
                plan=row["plan"],
                created_at=row["created_at"],
            )
        return None

    def create_session(self, user_id: int, ttl_days: float = 30.0) -> str:
        token = f"sess_{uuid.uuid4().hex}"
        expires_at = time.time() + (ttl_days * 86400)
        conn = self._get_conn()
        cur = conn.cursor()
        cur.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)", (token, user_id, expires_at))
        conn.commit()
        conn.close()
        return token

    def get_user_by_session(self, token: str) -> Optional[UserAccount]:
        now = time.time()
        conn = self._get_conn()
        cur = conn.cursor()
        cur.execute("""
            SELECT u.* FROM users u
            JOIN sessions s ON u.id = s.user_id
            WHERE s.token = ? AND s.expires_at > ?
        """, (token, now))
        row = cur.fetchone()
        conn.close()

        if row:
            return UserAccount(id=row["id"], email=row["email"], plan=row["plan"], created_at=row["created_at"])
        return None

    def create_api_key(self, user_id: int, label: str = "default") -> str:
        key = f"sentinel_live_{uuid.uuid4().hex}"
        now = time.time()
        conn = self._get_conn()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO api_keys (key, user_id, label, created_at, is_active)
            VALUES (?, ?, ?, ?, 1)
        """, (key, user_id, label, now))
        conn.commit()
        conn.close()
        return key

    def get_user_by_api_key(self, api_key: str) -> Optional[UserAccount]:
        conn = self._get_conn()
        cur = conn.cursor()
        cur.execute("""
            SELECT u.* FROM users u
            JOIN api_keys k ON u.id = k.user_id
            WHERE k.key = ? AND k.is_active = 1
        """, (api_key,))
        row = cur.fetchone()

        if row:
            cur.execute("UPDATE api_keys SET last_used_at = ? WHERE key = ?", (time.time(), api_key))
            conn.commit()
            conn.close()
            return UserAccount(id=row["id"], email=row["email"], plan=row["plan"], created_at=row["created_at"])

        conn.close()
        return None

    def list_api_keys(self, user_id: int) -> list[dict]:
        conn = self._get_conn()
        cur = conn.cursor()
        cur.execute("SELECT key, label, created_at, last_used_at, is_active FROM api_keys WHERE user_id = ?", (user_id,))
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]
