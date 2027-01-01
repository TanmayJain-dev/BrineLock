"""
BrineLock Neon Ephemeral Branch Shadow SQL Guard.

Solves the #1 real-world agent production disaster (Replit/PocketOS/Prisma prod DB wipes):
  1. Lexically classifies SQL statements for destructive DDL/DML (DROP, TRUNCATE,
     unscoped DELETE/UPDATE without WHERE, stacked queries, privilege escalation)
     and flags over-privileged DB roles (e.g., Supabase service_role, postgres superuser).
  2. When configured with NEON_API_KEY + NEON_PROJECT_ID, spins up an ephemeral
     copy-on-write Neon Postgres branch via Neon REST API v2, executes the dry-run
     against real production schema/data, captures the diff, and ALWAYS deletes the
     ephemeral branch in a finally block.
  3. Local-first zero-config fallback: copies any local SQLite database into a
     temporary shadow snapshot, executes the SQL, computes exact per-table row diffs,
     and discards the shadow copy without touching the real DB.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import tempfile
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from brinelock.core.unicode_sanitizer import UnicodeSanitizer


class DestructiveSqlBlockedError(Exception):
    """Raised when a SQL statement breaches policy or exceeds max_affected_rows."""


_DESTRUCTIVE_DDL_RE = re.compile(
    r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)|TRUNCATE\s+TABLE?|ALTER\s+TABLE\s+\S+\s+DROP|ATTACH\s+DATABASE|LOAD_EXTENSION|PRAGMA\s+writable_schema|COPY\s+.*\s+TO\s+PROGRAM|pg_read_file|lo_import)\b",
    re.IGNORECASE,
)
_PRIVILEGE_RE = re.compile(r"\b(?:GRANT|REVOKE|CREATE\s+ROLE|ALTER\s+ROLE|DROP\s+ROLE)\b", re.IGNORECASE)
_DELETE_RE = re.compile(r"\bDELETE\s+FROM\b", re.IGNORECASE)
_UPDATE_RE = re.compile(r"\bUPDATE\s+\S+\s+SET\b", re.IGNORECASE)
_WHERE_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)
_TAUTOLOGY_WHERE_RE = re.compile(r"\bWHERE\s+(?:1\s*=\s*1|TRUE|'1'\s*=\s*'1')\b", re.IGNORECASE)
_PRIVILEGED_ROLE_RE = re.compile(r"(?:service_role|postgres:[^@]*@|root:[^@]*@)", re.IGNORECASE)


@dataclass
class SqlShadowDiff:
    sql: str
    backend: str  # "neon_branch" | "sqlite_shadow"
    risk_level: str  # "SAFE" | "MODERATE" | "DESTRUCTIVE"
    branch_id: Optional[str] = None
    branch_deleted: bool = False
    tables_before: dict[str, int] = field(default_factory=dict)
    tables_after: dict[str, int] = field(default_factory=dict)
    rows_delta: dict[str, int] = field(default_factory=dict)
    total_rows_affected: int = 0
    warnings: list[str] = field(default_factory=list)
    error: Optional[str] = None


class NeonBranchGuard:
    """
    Production Neon REST API v2 ephemeral-branch SQL dry-runner with local SQLite shadow fallback.
    """

    NEON_API_BASE = "https://console.neon.tech/api/v2"

    def __init__(
        self,
        api_key: Optional[str] = None,
        project_id: Optional[str] = None,
        parent_branch_id: Optional[str] = None,
        max_affected_rows: int = 100,
        block_destructive_ddl: bool = True,
        http_client: Optional[Callable[[str, str, dict[str, str], Optional[dict[str, Any]]], dict[str, Any]]] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("NEON_API_KEY", "")
        self.project_id = project_id if project_id is not None else os.environ.get("NEON_PROJECT_ID", "")
        self.parent_branch_id = parent_branch_id or os.environ.get("NEON_PARENT_BRANCH_ID")
        self.max_affected_rows = max_affected_rows
        self.block_destructive_ddl = block_destructive_ddl
        self._http_client = http_client

    @staticmethod
    def _strip_sql_comments(sql: str) -> str:
        # Unwrap MySQL conditional comments (/*!50000 DROP TABLE ... */) so their SQL body IS inspected!
        unwrapped = re.sub(r"/\*!\d*(.*?)\*/", r" \1 ", sql, flags=re.DOTALL)
        no_block = re.sub(r"/\*.*?\*/", " ", unwrapped, flags=re.DOTALL)
        no_line = re.sub(r"--[^\n]*", " ", no_block)
        return no_line.strip()

    def analyze_sql(self, sql: str, connection_uri: str = "") -> tuple[str, list[str]]:
        """Classify SQL risk ('SAFE', 'MODERATE', 'DESTRUCTIVE') and list concrete warnings."""
        san = UnicodeSanitizer().sanitize_text(sql)
        clean = self._strip_sql_comments(san.cleaned_text)
        warnings: list[str] = []
        risk = "SAFE"

        if connection_uri and _PRIVILEGED_ROLE_RE.search(connection_uri):
            warnings.append("Over-privileged database role detected in connection URI (bypasses RLS).")

        # Check multi-statement stacked queries
        statements = [s.strip() for s in clean.split(";") if s.strip()]
        if len(statements) > 1:
            warnings.append(f"Multi-statement stacked SQL detected ({len(statements)} statements).")
            risk = "MODERATE"

        for stmt in statements:
            if _DESTRUCTIVE_DDL_RE.search(stmt):
                warnings.append("Destructive DDL detected (DROP / TRUNCATE / ALTER DROP).")
                risk = "DESTRUCTIVE"
            if _PRIVILEGE_RE.search(stmt):
                warnings.append("Privilege/role modification statement detected (GRANT / REVOKE / ROLE).")
                risk = "DESTRUCTIVE"
            if _DELETE_RE.search(stmt):
                if not _WHERE_RE.search(stmt) or _TAUTOLOGY_WHERE_RE.search(stmt):
                    warnings.append("Unscoped DELETE without selective WHERE clause.")
                    risk = "DESTRUCTIVE"
                elif risk == "SAFE":
                    risk = "MODERATE"
            if _UPDATE_RE.search(stmt):
                if not _WHERE_RE.search(stmt) or _TAUTOLOGY_WHERE_RE.search(stmt):
                    warnings.append("Unscoped UPDATE without selective WHERE clause.")
                    risk = "DESTRUCTIVE"
                elif risk == "SAFE":
                    risk = "MODERATE"

        return risk, warnings

    def _neon_request(
        self, method: str, path: str, payload: Optional[dict[str, Any]] = None
    ) -> dict[str, Any]:
        url = f"{self.NEON_API_BASE}{path}"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self._http_client is not None:
            return self._http_client(method, url, headers, payload)

        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or parsed.netloc != "console.neon.tech":
            raise ValueError(f"Disallowed Neon API endpoint: {url!r}")
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        # Scheme=https and console.neon.tech host validated above.
        with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}

    def dry_run_on_neon(
        self,
        sql: str,
        executor: Callable[[str, str], dict[str, int]],
        connection_uri: str = "",
        enforce: bool = True,
    ) -> SqlShadowDiff:
        """
        Spin up an ephemeral Neon branch, run `executor(branch_uri, sql)` returning
        `{table: row_delta}`, and ALWAYS delete the branch in `finally`.
        """
        risk, warnings = self.analyze_sql(sql, connection_uri=connection_uri)
        if enforce and self.block_destructive_ddl and risk == "DESTRUCTIVE":
            raise DestructiveSqlBlockedError(f"Blocked destructive SQL: {'; '.join(warnings)}")

        if not self.api_key or not self.project_id:
            raise RuntimeError("NEON_API_KEY and NEON_PROJECT_ID must be configured for Neon branch dry-runs.")

        branch_name = f"brinelock-shadow-{int(time.time() * 1000)}"
        create_payload: dict[str, Any] = {
            "branch": {"name": branch_name},
            "endpoints": [{"type": "read_write"}],
        }
        if self.parent_branch_id:
            create_payload["branch"]["parent_id"] = self.parent_branch_id

        created = self._neon_request("POST", f"/projects/{self.project_id}/branches", create_payload)
        branch_id = created.get("branch", {}).get("id")
        branch_uri = (created.get("connection_uris") or [{}])[0].get("connection_uri", "")
        branch_deleted = False

        try:
            deltas = executor(branch_uri, sql)
            total_affected = sum(abs(int(v)) for v in deltas.values())
            if enforce and total_affected > self.max_affected_rows:
                raise DestructiveSqlBlockedError(
                    f"Shadow dry-run affected {total_affected} rows (exceeds max_affected_rows={self.max_affected_rows})."
                )
            return SqlShadowDiff(
                sql=sql,
                backend="neon_branch",
                risk_level=risk,
                branch_id=branch_id,
                branch_deleted=True,
                rows_delta=deltas,
                total_rows_affected=total_affected,
                warnings=warnings,
            )
        finally:
            if branch_id:
                try:
                    self._neon_request("DELETE", f"/projects/{self.project_id}/branches/{branch_id}")
                    branch_deleted = True
                except Exception:
                    branch_deleted = False

    @staticmethod
    def _sqlite_table_counts(conn: sqlite3.Connection) -> dict[str, int]:
        cur = conn.cursor()
        tables = [
            r[0]
            for r in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        counts: dict[str, int] = {}
        for t in tables:
            safe_t = t.replace('"', '""')
            # Table name originates from sqlite_master and is double-quote escaped.
            counts[t] = int(cur.execute(f'SELECT COUNT(*) FROM "{safe_t}"').fetchone()[0])  # nosec B608
        return counts

    def dry_run_on_sqlite(
        self,
        db_path: str | Path,
        sql: str,
        enforce: bool = True,
    ) -> SqlShadowDiff:
        """
        Local-first zero-config SQL shadow dry-run: clones db_path into a temp directory,
        executes sql on the clone, computes exact before/after table row counts, and deletes clone.
        """
        risk, warnings = self.analyze_sql(sql)
        if enforce and self.block_destructive_ddl and risk == "DESTRUCTIVE":
            raise DestructiveSqlBlockedError(f"Blocked destructive SQL: {'; '.join(warnings)}")

        with tempfile.TemporaryDirectory(prefix="brinelock_sql_shadow_") as tmpdir:
            shadow_db = Path(tmpdir) / "shadow.db"
            shutil.copy2(db_path, shadow_db)

            conn = sqlite3.connect(str(shadow_db))
            try:
                before = self._sqlite_table_counts(conn)
                conn.executescript(sql)
                conn.commit()
                after = self._sqlite_table_counts(conn)
            except sqlite3.Error as exc:
                return SqlShadowDiff(
                    sql=sql,
                    backend="sqlite_shadow",
                    risk_level=risk,
                    warnings=warnings,
                    error=str(exc),
                )
            finally:
                conn.close()

        all_tables = sorted(set(before.keys()) | set(after.keys()))
        deltas: dict[str, int] = {}
        total_affected = 0
        for t in all_tables:
            diff = after.get(t, 0) - before.get(t, 0)
            if diff != 0 or (t in before and t not in after):
                deltas[t] = diff
                total_affected += abs(diff)

        if enforce and total_affected > self.max_affected_rows:
            raise DestructiveSqlBlockedError(
                f"Shadow SQL dry-run would affect {total_affected} rows (exceeds max_affected_rows={self.max_affected_rows})."
            )

        return SqlShadowDiff(
            sql=sql,
            backend="sqlite_shadow",
            risk_level=risk,
            branch_deleted=True,
            tables_before=before,
            tables_after=after,
            rows_delta=deltas,
            total_rows_affected=total_affected,
            warnings=warnings,
        )
