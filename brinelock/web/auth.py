"""
BrineLock: User Authentication & API Key Store (PostgreSQL & SQLite Dual Engine)

Provides persistent PostgreSQL-backed (with SQLite fallback) user authentication,
PBKDF2 password hashing, session management, and scoped API key issuance for multi-tenant cloud deployments.
Designed for serverless Vercel runtimes and self-hosted environments.
"""

from __future__ import annotations

import os
import time
import json
import uuid
import hmac
import hashlib
import sys
import sqlite3
from typing import Optional
from dataclasses import dataclass, asdict

try:
    import psycopg2
    import psycopg2.extras
    PSYCOPG2_AVAILABLE = True
except ImportError:
    PSYCOPG2_AVAILABLE = False


class DatabaseUnavailableError(RuntimeError):
    """Raised when the configured PostgreSQL authentication database cannot be reached."""
    pass


class PolicyCorruptError(RuntimeError):
    """Raised when persisted PCRE policy JSON is corrupted (fail-closed)."""
    pass


@dataclass
class UserAccount:
    id: int
    email: str
    plan: str
    created_at: float
    display_name: str = ""
    organization_name: str = ""
    phone_number: str = ""
    phone_verified: bool = False
    telegram_chat_id: str = ""
    preferred_channel: str = "whatsapp"

    def to_dict(self) -> dict:
        return asdict(self)


class UserStore:
    """
    Dual-engine user & API key store.
    Uses PostgreSQL if DATABASE_URL or POSTGRES_URL is configured and psycopg2 is available;
    falls back to SQLite for local development or ephemeral serverless execution.
    """

    KNOWN_SEED_KEY = "sentinel_live_5a02b2f4cac340409b16e59aa4da595e"
    BRINELOCK_SEED_KEY = "brinelock_live_5a02b2f4cac340409b16e59aa4da595e"
    SEED_EMAIL = "tanmay@brinelock.dev"

    def __init__(self, db_path: Optional[str] = None):
        db_url = None if db_path else (os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL"))
        if db_url and db_url.startswith("postgres://"):
            db_url = db_url.replace("postgres://", "postgresql://", 1)

        self._db_initialized = False
        self._last_db_error: Optional[str] = None

        if db_url and PSYCOPG2_AVAILABLE:
            self.is_postgres = True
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
            self.is_postgres = False

        try:
            self._init_db()
        except DatabaseUnavailableError as exc:
            # Allow serverless cold starts to boot static/marketing pages even if Postgres is down
            self._last_db_error = str(exc)
            print(f"[brinelock.auth] Warning: {exc}", file=sys.stderr)

    def _connect_raw(self):
        if self.is_postgres:
            try:
                return psycopg2.connect(self.db_url, connect_timeout=5)
            except psycopg2.Error as exc:
                raise DatabaseUnavailableError(
                    f"PostgreSQL connection failed ({type(exc).__name__})."
                ) from exc
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _get_conn(self):
        if self.is_postgres and not self._db_initialized:
            self._init_db()
        return self._connect_raw()

    def _init_db(self):
        conn = self._connect_raw()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                try:
                    # Serialize concurrent serverless cold-start DDL to prevent UniqueViolation/DuplicateTable races
                    cur.execute("SELECT pg_advisory_xact_lock(hashtext('brinelock_schema_init'));")
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS users (
                            id SERIAL PRIMARY KEY,
                            email TEXT UNIQUE NOT NULL,
                            password_hash TEXT NOT NULL,
                            salt TEXT NOT NULL,
                            plan TEXT DEFAULT 'free',
                            created_at DOUBLE PRECISION NOT NULL
                        );
                    """)
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS api_keys (
                            key TEXT PRIMARY KEY,
                            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                            label TEXT DEFAULT 'default',
                            created_at DOUBLE PRECISION NOT NULL,
                            last_used_at DOUBLE PRECISION,
                            is_active INTEGER DEFAULT 1
                        );
                    """)
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS sessions (
                            token TEXT PRIMARY KEY,
                            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                            expires_at DOUBLE PRECISION NOT NULL
                        );
                    """)
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS consumed_hitl_jtis (
                            jti TEXT PRIMARY KEY,
                            expires_at DOUBLE PRECISION NOT NULL
                        );
                    """)
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS rolling_spend_events (
                            id SERIAL PRIMARY KEY,
                            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                            amount_usd DOUBLE PRECISION NOT NULL,
                            created_at DOUBLE PRECISION NOT NULL
                        );
                    """)
                    cur.execute("""
                        CREATE INDEX IF NOT EXISTS idx_rolling_spend_user_time
                        ON rolling_spend_events (user_id, created_at);
                    """)
                    for col_sql in (
                        "ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name TEXT DEFAULT ''",
                        "ALTER TABLE users ADD COLUMN IF NOT EXISTS organization_name TEXT DEFAULT ''",
                        "ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_number TEXT DEFAULT ''",
                        "ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_verified INTEGER DEFAULT 0",
                        "ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_chat_id TEXT DEFAULT ''",
                        "ALTER TABLE users ADD COLUMN IF NOT EXISTS preferred_channel TEXT DEFAULT 'whatsapp'",
                        "ALTER TABLE users ADD COLUMN IF NOT EXISTS pcre_config_json TEXT DEFAULT ''",
                    ):
                        cur.execute(col_sql)
                    conn.commit()
                except psycopg2.Error as exc:
                    raise DatabaseUnavailableError(
                        f"PostgreSQL schema initialization failed ({type(exc).__name__})."
                    ) from exc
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
                    CREATE TABLE IF NOT EXISTS consumed_hitl_jtis (
                        jti TEXT PRIMARY KEY,
                        expires_at REAL NOT NULL
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS rolling_spend_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER NOT NULL,
                        amount_usd REAL NOT NULL,
                        created_at REAL NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_rolling_spend_user_time
                    ON rolling_spend_events (user_id, created_at)
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS sessions (
                        token TEXT PRIMARY KEY,
                        user_id INTEGER NOT NULL,
                        expires_at REAL NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(id)
                    )
                """)
                existing_cols = {r[1] for r in cur.execute("PRAGMA table_info(users)").fetchall()}
                for col_name, col_def in (
                    ("display_name", "TEXT DEFAULT ''"),
                    ("organization_name", "TEXT DEFAULT ''"),
                    ("phone_number", "TEXT DEFAULT ''"),
                    ("phone_verified", "INTEGER DEFAULT 0"),
                    ("telegram_chat_id", "TEXT DEFAULT ''"),
                    ("preferred_channel", "TEXT DEFAULT 'whatsapp'"),
                    ("pcre_config_json", "TEXT DEFAULT ''"),
                ):
                    if col_name not in existing_cols:
                        cur.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")
                conn.commit()
            self._db_initialized = True
            self._last_db_error = None
        finally:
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

    def _row_to_user(self, row) -> UserAccount:
        if isinstance(row, dict) or hasattr(row, "keys"):
            return UserAccount(
                id=row["id"],
                email=row["email"],
                plan=row["plan"],
                created_at=row["created_at"],
                display_name=row["display_name"] if "display_name" in row.keys() and row["display_name"] else "",
                organization_name=row["organization_name"] if "organization_name" in row.keys() and row["organization_name"] else "",
                phone_number=row["phone_number"] if "phone_number" in row.keys() and row["phone_number"] else "",
                phone_verified=bool(row["phone_verified"]) if "phone_verified" in row.keys() else False,
                telegram_chat_id=row["telegram_chat_id"] if "telegram_chat_id" in row.keys() and row["telegram_chat_id"] else "",
                preferred_channel=row["preferred_channel"] if "preferred_channel" in row.keys() and row["preferred_channel"] else "whatsapp",
            )
        return UserAccount(
            id=row[0],
            email=row[1],
            plan=row[2],
            created_at=row[3],
            display_name=row[4] if len(row) > 4 and row[4] else "",
            organization_name=row[5] if len(row) > 5 and row[5] else "",
            phone_number=row[6] if len(row) > 6 and row[6] else "",
            phone_verified=bool(row[7]) if len(row) > 7 else False,
            telegram_chat_id=row[8] if len(row) > 8 and row[8] else "",
            preferred_channel=row[9] if len(row) > 9 and row[9] else "whatsapp",
        )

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
            return self._row_to_user(row)
        return None

    def register_or_login_oauth(
        self, email: str, provider: str = "google", plan: str = "free", display_name: str = ""
    ) -> UserAccount:
        email = email.strip().lower()
        now = time.time()
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute("SELECT * FROM users WHERE email = %s", (email,))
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
                    return self._row_to_user(row)

                salt = os.urandom(16)
                pwd_hash = self._hash_password(f"oauth:{provider}:{os.urandom(16).hex()}", salt)
                cur.execute(
                    "INSERT INTO users (email, password_hash, salt, plan, created_at, display_name) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                    (email, pwd_hash, salt.hex(), plan, now, display_name)
                )
                user_id = cur.fetchone()["id"]
                key = f"brinelock_live_{uuid.uuid4().hex}"
                cur.execute(
                    "INSERT INTO api_keys (key, user_id, label, created_at, is_active) VALUES (%s, %s, %s, %s, 1)",
                    (key, user_id, f"{provider.title()} Primary Key", now)
                )
                conn.commit()
                return UserAccount(id=user_id, email=email, plan=plan, created_at=now, display_name=display_name)
            else:
                cur = conn.cursor()
                cur.execute("SELECT * FROM users WHERE email = ?", (email,))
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
                    return self._row_to_user(row)

                salt = os.urandom(16)
                pwd_hash = self._hash_password(f"oauth:{provider}:{os.urandom(16).hex()}", salt)
                cur.execute(
                    "INSERT INTO users (email, password_hash, salt, plan, created_at, display_name) VALUES (?, ?, ?, ?, ?, ?)",
                    (email, pwd_hash, salt.hex(), plan, now, display_name)
                )
                user_id = cur.lastrowid
                key = f"brinelock_live_{uuid.uuid4().hex}"
                cur.execute(
                    "INSERT INTO api_keys (key, user_id, label, created_at, is_active) VALUES (?, ?, ?, ?, 1)",
                    (key, user_id, f"{provider.title()} Primary Key", now)
                )
                conn.commit()
                return UserAccount(id=user_id, email=email, plan=plan, created_at=now, display_name=display_name)
        finally:
            conn.close()

    def get_user_by_id(self, user_id: int) -> Optional[UserAccount]:
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
                cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
                row = cur.fetchone()
            else:
                cur = conn.cursor()
                cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
                row = cur.fetchone()
            return self._row_to_user(row) if row else None
        finally:
            conn.close()

    def update_user_profile(
        self,
        user_id: int,
        display_name: Optional[str] = None,
        organization_name: Optional[str] = None,
        telegram_chat_id: Optional[str] = None,
        preferred_channel: Optional[str] = None,
    ) -> Optional[UserAccount]:
        user = self.get_user_by_id(user_id)
        if not user:
            return None
        new_display = display_name if display_name is not None else user.display_name
        new_org = organization_name if organization_name is not None else user.organization_name
        new_tg = telegram_chat_id if telegram_chat_id is not None else user.telegram_chat_id
        new_chan = preferred_channel if preferred_channel in ("telegram", "whatsapp") else user.preferred_channel
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE users SET display_name = %s, organization_name = %s, telegram_chat_id = %s, preferred_channel = %s WHERE id = %s",
                    (new_display, new_org, new_tg, new_chan, user_id),
                )
            else:
                conn.execute(
                    "UPDATE users SET display_name = ?, organization_name = ?, telegram_chat_id = ?, preferred_channel = ? WHERE id = ?",
                    (new_display, new_org, new_tg, new_chan, user_id),
                )
            conn.commit()
        finally:
            conn.close()
        return self.get_user_by_id(user_id)

    def mark_phone_verified(self, user_id: int, phone_number: str) -> Optional[UserAccount]:
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor()
                cur.execute(
                    "UPDATE users SET phone_number = %s, phone_verified = 1 WHERE id = %s",
                    (phone_number, user_id),
                )
            else:
                conn.execute(
                    "UPDATE users SET phone_number = ?, phone_verified = 1 WHERE id = ?",
                    (phone_number, user_id),
                )
            conn.commit()
        finally:
            conn.close()
        return self.get_user_by_id(user_id)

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
            return self._row_to_user(row)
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
                return self._row_to_user(row)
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



    def revoke_session(self, token: str) -> None:
        if not token:
            return
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("DELETE FROM sessions WHERE token = %s", (token,))
            else:
                cur.execute("DELETE FROM sessions WHERE token = ?", (token,))
            conn.commit()
        finally:
            conn.close()

    def count_users(self) -> int:
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM users")
            row = cur.fetchone()
            if not row:
                return 0
            return int(row[0] if not isinstance(row, dict) else list(row.values())[0])
        finally:
            conn.close()

    def is_user_admin(self, user: Optional[UserAccount]) -> bool:
        if not user:
            return False
        if user.id == 1 or user.plan == "admin":
            return True
        admin_emails = {
            e.strip().lower()
            for e in os.environ.get(
                "ADMIN_EMAILS",
                "tanmay@brinelock.dev,tanmay@agent-sentinel.dev,tanmay.08414802725@cse.mait.ac.in",
            ).split(",")
            if e.strip()
        }
        return user.email.lower() in admin_emails

    def update_user_plan(self, user_id: int, plan: str) -> Optional[UserAccount]:
        valid_plans = ("free", "pro", "enterprise", "admin")
        if plan not in valid_plans:
            raise ValueError(f"Invalid plan '{plan}'. Valid: {valid_plans}")
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("UPDATE users SET plan = %s WHERE id = %s", (plan, user_id))
            else:
                cur.execute("UPDATE users SET plan = ? WHERE id = ?", (plan, user_id))
            conn.commit()
        finally:
            conn.close()
        return self.get_user_by_id(user_id)

    def list_all_users_detailed(self) -> dict:
        conn = self._get_conn()
        try:
            if self.is_postgres:
                cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
            else:
                cur = conn.cursor()
            cur.execute("""
                SELECT
                    u.id,
                    u.email,
                    u.plan,
                    u.created_at,
                    u.display_name,
                    u.organization_name,
                    u.phone_number,
                    u.phone_verified,
                    u.telegram_chat_id,
                    u.preferred_channel,
                    COUNT(k.key) AS api_key_count,
                    MAX(k.last_used_at) AS last_used_at
                FROM users u
                LEFT JOIN api_keys k ON u.id = k.user_id AND k.is_active = 1
                GROUP BY u.id, u.email, u.plan, u.created_at, u.display_name, u.organization_name, u.phone_number, u.phone_verified, u.telegram_chat_id, u.preferred_channel
                ORDER BY u.id ASC
            """)
            rows = cur.fetchall()
            users_out = []
            verified_phones = 0
            telegram_linked = 0
            total_keys = 0
            for r in rows:
                d = dict(r)
                d["phone_verified"] = bool(d.get("phone_verified"))
                d["api_key_count"] = int(d.get("api_key_count") or 0)
                if d["phone_verified"]:
                    verified_phones += 1
                if d.get("telegram_chat_id"):
                    telegram_linked += 1
                total_keys += d["api_key_count"]
                users_out.append(d)
            return {
                "total_users": len(users_out),
                "verified_phones": verified_phones,
                "telegram_linked": telegram_linked,
                "total_api_keys": total_keys,
                "users": users_out,
            }
        finally:
            conn.close()


    def get_pcre_config(self, user_id: int) -> Optional[dict]:
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("SELECT pcre_config_json FROM users WHERE id = %s", (user_id,))
            else:
                cur.execute("SELECT pcre_config_json FROM users WHERE id = ?", (user_id,))
            row = cur.fetchone()
            if not row:
                return None
            raw = row[0] if not isinstance(row, dict) else row.get("pcre_config_json")
            if not raw:
                return None
            return json.loads(raw)
        except DatabaseUnavailableError:
            raise
        except json.JSONDecodeError as exc:
            raise PolicyCorruptError(f"Corrupt persisted PCRE policy JSON for user {user_id}") from exc
        finally:
            conn.close()

    def save_pcre_config(self, user_id: int, config: dict) -> None:
        raw = json.dumps(config, sort_keys=True)
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("UPDATE users SET pcre_config_json = %s WHERE id = %s", (raw, user_id))
            else:
                cur.execute("UPDATE users SET pcre_config_json = ? WHERE id = ?", (raw, user_id))
            conn.commit()
        finally:
            conn.close()


    def consume_hitl_jti(self, jti: str, expires_at: float) -> bool:
        """Atomically consume a single-use HITL token JTI and purge expired rows. Returns True once, False on replay."""
        if not isinstance(jti, str) or not jti.strip():
            return False
        now = time.time()
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("DELETE FROM consumed_hitl_jtis WHERE expires_at < %s", (now,))
                cur.execute(
                    "INSERT INTO consumed_hitl_jtis (jti, expires_at) VALUES (%s, %s) ON CONFLICT (jti) DO NOTHING RETURNING jti",
                    (jti, float(expires_at)),
                )
                inserted = cur.fetchone() is not None
            else:
                cur.execute("DELETE FROM consumed_hitl_jtis WHERE expires_at < ?", (now,))
                cur.execute(
                    "INSERT OR IGNORE INTO consumed_hitl_jtis (jti, expires_at) VALUES (?, ?)",
                    (jti, float(expires_at)),
                )
                inserted = cur.rowcount == 1
            conn.commit()
            return inserted
        finally:
            conn.close()

    def get_rolling_spend_1h(self, user_id: int, now: Optional[float] = None) -> float:
        """Return total approved spend for user_id over the past 3600 seconds (pruning expired rows)."""
        ts = time.time() if now is None else float(now)
        cutoff = ts - 3600.0
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("DELETE FROM rolling_spend_events WHERE created_at < %s", (cutoff,))
                cur.execute(
                    "SELECT COALESCE(SUM(amount_usd), 0.0) FROM rolling_spend_events WHERE user_id = %s AND created_at >= %s",
                    (user_id, cutoff),
                )
            else:
                cur.execute("DELETE FROM rolling_spend_events WHERE created_at < ?", (cutoff,))
                cur.execute(
                    "SELECT COALESCE(SUM(amount_usd), 0.0) FROM rolling_spend_events WHERE user_id = ? AND created_at >= ?",
                    (user_id, cutoff),
                )
            row = cur.fetchone()
            conn.commit()
            return round(float(row[0] or 0.0), 2) if row else 0.0
        finally:
            conn.close()

    def record_spend_event(self, user_id: int, amount_usd: float, now: Optional[float] = None) -> None:
        """Persist an executed finance spend event for multi-instance rolling-window enforcement."""
        amt = float(amount_usd)
        if amt <= 0:
            return
        ts = time.time() if now is None else float(now)
        cutoff = ts - 3600.0
        conn = self._get_conn()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("DELETE FROM rolling_spend_events WHERE created_at < %s", (cutoff,))
                cur.execute(
                    "INSERT INTO rolling_spend_events (user_id, amount_usd, created_at) VALUES (%s, %s, %s)",
                    (user_id, amt, ts),
                )
            else:
                cur.execute("DELETE FROM rolling_spend_events WHERE created_at < ?", (cutoff,))
                cur.execute(
                    "INSERT INTO rolling_spend_events (user_id, amount_usd, created_at) VALUES (?, ?, ?)",
                    (user_id, amt, ts),
                )
            conn.commit()
        finally:
            conn.close()


AuthStore = UserStore
