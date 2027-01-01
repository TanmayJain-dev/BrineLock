"""
BrineLock Persistent Serverless-Safe Sliding-Window Rate Limiter.

Replaces RAM-only rate limits on multi-worker and serverless (Vercel/Lambda)
deployments. Uses PostgreSQL (when DATABASE_URL / POSTGRES_URL is configured and
psycopg2 is installed) or SQLite (WAL mode, atomic BEGIN IMMEDIATE transactions)
so rate limits survive cold starts and hold across concurrent workers.
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
import time
from typing import Callable, Optional

try:
    import psycopg2
    _PSYCOPG2_OK = True
except ImportError:
    _PSYCOPG2_OK = False


class PersistentRateLimiter:
    """
    Drop-in replacement for SlidingWindowRateLimiter with identical `.allow(key, limit, window_seconds)`
    signature, backed by PostgreSQL or SQLite WAL for cross-worker durability.
    """

    def __init__(
        self,
        db_path: Optional[str] = None,
        db_url: Optional[str] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self._clock = clock or time.time
        self._lock = threading.Lock()
        env_url = db_url if db_url is not None else (
            None if db_path else (os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL"))
        )
        if env_url and env_url.startswith("postgres://"):
            env_url = env_url.replace("postgres://", "postgresql://", 1)

        self.is_postgres = bool(env_url and _PSYCOPG2_OK)
        self.db_url = env_url if self.is_postgres else None
        if not self.is_postgres:
            default_path = (
                os.path.join(tempfile.gettempdir(), "brinelock_ratelimit.db")
                if (os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
                else "brinelock_ratelimit.db"
            )
            self.db_path = os.path.abspath(db_path or default_path)
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        else:
            self.db_path = None

        self._init_schema()

    def _connect(self):
        if self.is_postgres:
            return psycopg2.connect(self.db_url, connect_timeout=5)
        conn = sqlite3.connect(self.db_path, timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            cur = conn.cursor()
            if self.is_postgres:
                cur.execute("SELECT pg_advisory_xact_lock(hashtext('brinelock_rl_init'));")
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS rate_limit_hits (
                        id SERIAL PRIMARY KEY,
                        bucket_key TEXT NOT NULL,
                        hit_ts DOUBLE PRECISION NOT NULL
                    );
                """)
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_rl_bucket_ts
                    ON rate_limit_hits (bucket_key, hit_ts);
                """)
                conn.commit()
            else:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS rate_limit_hits (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        bucket_key TEXT NOT NULL,
                        hit_ts REAL NOT NULL
                    )
                """)
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_rl_bucket_ts
                    ON rate_limit_hits (bucket_key, hit_ts)
                """)
        finally:
            conn.close()

    def allow(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """
        Atomically check and record a hit in the sliding window.
        Returns (allowed: bool, retry_after_seconds: int).
        """
        now = float(self._clock())
        cutoff = now - float(window_seconds)

        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                if self.is_postgres:
                    cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s));", (f"rl:{key}",))
                    cur.execute("DELETE FROM rate_limit_hits WHERE bucket_key = %s AND hit_ts <= %s;", (key, cutoff))
                    cur.execute(
                        "SELECT COUNT(*), MIN(hit_ts) FROM rate_limit_hits WHERE bucket_key = %s;",
                        (key,),
                    )
                    count, oldest = cur.fetchone()
                    if int(count or 0) >= limit:
                        retry_after = max(1, int(window_seconds - (now - float(oldest or now))))
                        conn.commit()
                        return False, retry_after
                    cur.execute(
                        "INSERT INTO rate_limit_hits (bucket_key, hit_ts) VALUES (%s, %s);",
                        (key, now),
                    )
                    conn.commit()
                    return True, 0
                else:
                    cur.execute("BEGIN IMMEDIATE;")
                    cur.execute("DELETE FROM rate_limit_hits WHERE bucket_key = ? AND hit_ts <= ?;", (key, cutoff))
                    cur.execute(
                        "SELECT COUNT(*), MIN(hit_ts) FROM rate_limit_hits WHERE bucket_key = ?;",
                        (key,),
                    )
                    count, oldest = cur.fetchone()
                    if int(count or 0) >= limit:
                        retry_after = max(1, int(window_seconds - (now - float(oldest or now))))
                        cur.execute("COMMIT;")
                        return False, retry_after
                    cur.execute(
                        "INSERT INTO rate_limit_hits (bucket_key, hit_ts) VALUES (?, ?);",
                        (key, now),
                    )
                    cur.execute("COMMIT;")
                    return True, 0
            except Exception:
                try:
                    if not self.is_postgres:
                        conn.execute("ROLLBACK;")
                    else:
                        conn.rollback()
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    check = allow
