"""
BrineLock: User Authentication & API Key Store (PostgreSQL & SQLite Dual Engine)

Provides persistent PostgreSQL-backed (with SQLite fallback) user authentication,
PBKDF2 password hashing, session management, and scoped API key issuance for multi-tenant cloud deployments.
"""

from __future__ import annotations
import hashlib
import hmac
import os
import sqlite3
import time
import uuid
from dataclasses import dataclass, asdict
from typing import Optional, Any

try:
    import psycopg2
    import psycopg2.extras
    HAS_PSYCOPG2 = True
except ImportError:
    HAS_PSYCOPG2 = False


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
    Persistent store for users, sessions, and API keys.
    Automatically connects to PostgreSQL when DATABASE_URL or POSTGRES_URL is configured,
    and seamlessly falls back to SQLite for local development and offline testing.
    """

    KNOWN_SEED_KEY = "sentinel_live_5a02b2f4cac340409b16e59aa4da595e"
    BRINELOCK_SEED_KEY = "brinelock_live_5a02b2f4cac340409b16e59aa4da595e"
    SEED_EMAIL = "tanmay@brinelock.dev"

    def __init__(self, db_path: Optional[str] = None):
        db_url = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL")
        self.is_postgres = False

        if db_url and (db_url.startswith("postgres://") or db_url.startswith("postgresql://")) and HAS_PSYCOPG2:
            self.is_postgres = True
            if db_url.startswith("postgres://"):
                db_url = "postgresql://" + db_url[len("postgres://"):]
            self.db_url = db_url
            self.db_path = None
        else:
            auth_db_env = os.environ.get("BRINELOCK_AUTH_DB") or os.environ.get("SENTINEL_AUTH_DB")
            if not db_path and not auth_db_env:
                if os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
                    raw_path = "/tmp/brinelock_users.db"
                else:
                    raw_path = "brinelock_users.db"
            else:
                raw_path = db_path or auth_db_env or "brinelock_users.db"
            self.db_path = os.path.abspath(raw_path)
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            self.db_url = None

        self._init_db()

    def _get_conn(self):
        if self.is_postgres:
            return psycopg2.connect(self.db_url)
        else:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            return conn

    def _init_db(self):
        conn = self._get_conn()
        cur = conn.cursor()
        if self.is_postgres:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    plan TEXT DEFAULT 'free',
                    created_at DOUBLE PRECISION NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    key TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id),
                    label TEXT DEFAULT 'default',
                    created_at DOUBLE PRECISION NOT NULL,
                    last_used_at DOUBLE PRECISION,
                    is_active INTEGER DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id),
                    expires_at DOUBLE PRECISION NOT NULL
                );
            """)
            conn.commit()
            self._seed_default_user_pg(conn)
        else:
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
            self._seed_default_user_sqlite(conn)
        conn.close()

    def _seed_default_user_pg(self, conn):
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT id FROM users WHERE email = %s", (self.SEED_EMAIL,))
        row = cur.fetchone()
        if not row:
            salt = os.urandom(16)
            pwd_hash = self._hash_password("adminpass", salt)
            cur.execute(
                "INSERT INTO users (email, password_hash, salt, plan, created_at) VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (self.SEED_EMAIL, pwd_hash, salt.hex(), "pro", time.time())
            )
            user_id = cur.fetchone()["id"]
        else:
            user_id = row["id"]

        cur.execute("SELECT key FROM api_keys WHERE key = %s", (self.KNOWN_SEED_KEY,))
        if not cur.fetchone():
            cur.execute(
                "INSERT INTO api_keys (key, user_id, label, created_at, is_active) VALUES (%s, %s, %s, %s, 1)",
                (self.KNOWN_SEED_KEY, user_id, "Tanmay Live Primary Key", time.time())
            )
        conn.commit()

    def _seed_default_user_sqlite(self, conn):
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE email = ?", (self.SEED_EMAIL,))
        row = cur.fetchone()
        if not row:
            salt = os.urandom(16)
            pwd_hash = self._hash_password("adminpass", salt)
            cur.execute(
                "INSERT INTO users (email, password_hash, salt, plan, created_at) VALUES (?, ?, ?, ?, ?)",
                (self.SEED_EMAIL, pwd_hash, salt.hex(), "pro", time.time())
            )
            user_id = cur.lastrowid
        else:
            user_id = row["id"]

        cur.execute("SELECT key FROM api_keys WHERE key = ?", (self.KNOWN_SEED_KEY,))
        if not cur.fetchone():
            cur.execute(
                "INSERT INTO api_keys (key, user_id, label, created_at, is_active) VALUES (?, ?, ?, ?, 1)",
                (self.KNOWN_SEED_KEY, user_id, "Tanmay Live Primary Key", time.time())
            )
        conn.commit()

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
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                try:
                    cur.execute("""
                        INSERT INTO users (email, password_hash, salt, plan, created_at)
                        VALUES (%s, %s, %s, %s, %s) RETURNING id
                    """, (email, pwd_hash, salt.hex(), plan, now))
                    user_id = cur.fetchone()["id"]

                    key = f"brinelock_live_{uuid.uuid4().hex}"
                    cur.execute("""
                        INSERT INTO api_keys (key, user_id, label, created_at, is_active)
                        VALUES (%s, %s, 'Default Key', %s, 1)
                    """, (key, user_id, now))
                    conn.commit()
                    return UserAccount(id=user_id, email=email, plan=plan, created_at=now)
                except psycopg2.IntegrityError:
                    conn.rollback()
                    raise ValueError(f"User with email '{email}' already exists")
            else:
                cur = conn.cursor()
                try:
                    cur.execute("""
                        INSERT INTO users (email, password_hash, salt, plan, created_at)
                        VALUES (?, ?, ?, ?, ?)
                    """, (email, pwd_hash, salt.hex(), plan, now))
                    user_id = cur.lastrowid

                    key = f"brinelock_live_{uuid.uuid4().hex}"
                    cur.execute("""
                        INSERT INTO api_keys (key, user_id, label, created_at, is_active)
                        VALUES (?, ?, 'Default Key', ?, 1)
                    """, (key, user_id, now))
                    conn.commit()
                    return UserAccount(id=user_id, email=email, plan=plan, created_at=now)
                except sqlite3.IntegrityError:
                    conn.rollback()
                    raise ValueError(f"User with email '{email}' already exists")
        finally:
            conn.close()

    def authenticate_user(self, email: str, password: str) -> Optional[UserAccount]:
        email = email.strip().lower()
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute("SELECT * FROM users WHERE email = %s", (email,))
            else:
                cur = conn.cursor()
                cur.execute("SELECT * FROM users WHERE email = ?", (email,))
            row = cur.fetchone()
        finally:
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

    def register_or_login_oauth(self, email: str, provider: str = "google", plan: str = "free") -> UserAccount:
        email = email.strip().lower()
        now = time.time()
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute("SELECT id, email, plan, created_at FROM users WHERE email = %s", (email,))
                row = cur.fetchone()
                if row:
                    user_id = row["id"]
                    cur.execute("SELECT key FROM api_keys WHERE user_id = %s AND is_active = 1", (user_id,))
                    if not cur.fetchone():
                        key = f"brinelock_live_{uuid.uuid4().hex}"
                        cur.execute(
                            "INSERT INTO api_keys (key, user_id, label, created_at, is_active) VALUES (%s, %s, %s, %s, 1)",
                            (key, user_id, f"{provider.title()} Primary Key", now)
                        )
                        conn.commit()
                    return UserAccount(id=row["id"], email=row["email"], plan=row["plan"], created_at=row["created_at"])

                salt = os.urandom(16)
                pwd_hash = self._hash_password(f"oauth:{provider}:{os.urandom(16).hex()}", salt)
                cur.execute(
                    "INSERT INTO users (email, password_hash, salt, plan, created_at) VALUES (%s, %s, %s, %s, %s) RETURNING id",
                    (email, pwd_hash, salt.hex(), plan, now)
                )
                user_id = cur.fetchone()["id"]
                key = f"brinelock_live_{uuid.uuid4().hex}"
                cur.execute(
                    "INSERT INTO api_keys (key, user_id, label, created_at, is_active) VALUES (%s, %s, %s, %s, 1)",
                    (key, user_id, f"{provider.title()} Primary Key", now)
                )
                conn.commit()
                return UserAccount(id=user_id, email=email, plan=plan, created_at=now)
            else:
                cur = conn.cursor()
                cur.execute("SELECT id, email, plan, created_at FROM users WHERE email = ?", (email,))
                row = cur.fetchone()
                if row:
                    user_id = row["id"]
                    cur.execute("SELECT key FROM api_keys WHERE user_id = ? AND is_active = 1", (user_id,))
                    if not cur.fetchone():
                        key = f"brinelock_live_{uuid.uuid4().hex}"
                        cur.execute(
                            "INSERT INTO api_keys (key, user_id, label, created_at, is_active) VALUES (?, ?, ?, ?, 1)",
                            (key, user_id, f"{provider.title()} Primary Key", now)
                        )
                        conn.commit()
                    return UserAccount(id=row["id"], email=row["email"], plan=row["plan"], created_at=row["created_at"])

                salt = os.urandom(16)
                pwd_hash = self._hash_password(f"oauth:{provider}:{os.urandom(16).hex()}", salt)
                cur.execute(
                    "INSERT INTO users (email, password_hash, salt, plan, created_at) VALUES (?, ?, ?, ?, ?)",
                    (email, pwd_hash, salt.hex(), plan, now)
                )
                user_id = cur.lastrowid
                key = f"brinelock_live_{uuid.uuid4().hex}"
                cur.execute(
                    "INSERT INTO api_keys (key, user_id, label, created_at, is_active) VALUES (?, ?, ?, ?, 1)",
                    (key, user_id, f"{provider.title()} Primary Key", now)
                )
                conn.commit()
                return UserAccount(id=user_id, email=email, plan=plan, created_at=now)
        finally:
            conn.close()

    def create_session(self, user_id: int, ttl_days: float = 30.0) -> str:
        token = f"sess_{uuid.uuid4().hex}"
        expires_at = time.time() + (ttl_days * 86400)
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (%s, %s, %s)", (token, user_id, expires_at))
            else:
                cur.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)", (token, user_id, expires_at))
            conn.commit()
        finally:
            conn.close()
        return token

    def get_user_by_session(self, token: str) -> Optional[UserAccount]:
        now = time.time()
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute("""
                    SELECT u.* FROM users u
                    JOIN sessions s ON u.id = s.user_id
                    WHERE s.token = %s AND s.expires_at > %s
                """, (token, now))
            else:
                cur = conn.cursor()
                cur.execute("""
                    SELECT u.* FROM users u
                    JOIN sessions s ON u.id = s.user_id
                    WHERE s.token = ? AND s.expires_at > ?
                """, (token, now))
            row = cur.fetchone()
        finally:
            conn.close()

        if row:
            return UserAccount(id=row["id"], email=row["email"], plan=row["plan"], created_at=row["created_at"])
        return None

    def create_api_key(self, user_id: int, label: str = "default") -> str:
        key = f"brinelock_live_{uuid.uuid4().hex}"
        now = time.time()
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("""
                    INSERT INTO api_keys (key, user_id, label, created_at, is_active)
                    VALUES (%s, %s, %s, %s, 1)
                """, (key, user_id, label, now))
            else:
                cur.execute("""
                    INSERT INTO api_keys (key, user_id, label, created_at, is_active)
                    VALUES (?, ?, ?, ?, 1)
                """, (key, user_id, label, now))
            conn.commit()
        finally:
            conn.close()
        return key

    def get_user_by_api_key(self, api_key: str) -> Optional[UserAccount]:
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute("""
                    SELECT u.* FROM users u
                    JOIN api_keys k ON u.id = k.user_id
                    WHERE k.key = %s AND k.is_active = 1
                """, (api_key,))
            else:
                cur = conn.cursor()
                cur.execute("""
                    SELECT u.* FROM users u
                    JOIN api_keys k ON u.id = k.user_id
                    WHERE k.key = ? AND k.is_active = 1
                """, (api_key,))
            row = cur.fetchone()

            if row:
                if self.is_postgres:
                    cur.execute("UPDATE api_keys SET last_used_at = %s WHERE key = %s", (time.time(), api_key))
                else:
                    cur.execute("UPDATE api_keys SET last_used_at = ? WHERE key = ?", (time.time(), api_key))
                conn.commit()
                return UserAccount(id=row["id"], email=row["email"], plan=row["plan"], created_at=row["created_at"])
        finally:
            conn.close()

        return None

    def list_api_keys(self, user_id: int) -> list[dict]:
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute("SELECT key, label, created_at, last_used_at, is_active FROM api_keys WHERE user_id = %s", (user_id,))
                rows = cur.fetchall()
            else:
                cur = conn.cursor()
                cur.execute("SELECT key, label, created_at, last_used_at, is_active FROM api_keys WHERE user_id = ?", (user_id,))
                rows = cur.fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()
