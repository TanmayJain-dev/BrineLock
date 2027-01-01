"""
Agent-Sentinel: SQL AST & Transaction Proxy Sandbox

Intercepts and parses SQL statements before database execution.
Identifies destructive DDL queries (DROP, TRUNCATE) and simulates DML mutations
inside ephemeral savepoints with row-level before/after diffs and automated inverse SQL.
"""

from __future__ import annotations
import re
import sqlite3
from dataclasses import dataclass, asdict
from typing import Any, Optional


@dataclass
class SqlProxyDiff:
    query: str
    command_type: str  # "SELECT", "INSERT", "UPDATE", "DELETE", "DDL_DROP", "DDL_ALTER", "CUSTOM"
    target_table: str
    is_destructive_ddl: bool
    rows_affected: int
    before_records: list[dict[str, Any]]
    after_records: list[dict[str, Any]]
    inverse_sql: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SqlProxySandbox:
    """
    SQL proxy interceptor that parses statements and safely previews mutations.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path

    def parse_command(self, query: str) -> tuple[str, str, bool]:
        """
        Extracts command type, table name, and whether query is destructive DDL.
        """
        clean_q = re.sub(r"--.*$", "", query, flags=re.MULTILINE).strip()
        first_word = clean_q.split()[0].upper() if clean_q else "UNKNOWN"

        is_ddl = first_word in ("DROP", "TRUNCATE", "ALTER")
        table_name = "unknown"

        if first_word in ("SELECT", "DELETE"):
            m = re.search(r"\bFROM\s+([A-Za-z0-9_]+)", clean_q, re.IGNORECASE)
            if m:
                table_name = m.group(1)
        elif first_word == "INSERT":
            m = re.search(r"\bINTO\s+([A-Za-z0-9_]+)", clean_q, re.IGNORECASE)
            if m:
                table_name = m.group(1)
        elif first_word == "UPDATE":
            m = re.search(r"\bUPDATE\s+([A-Za-z0-9_]+)", clean_q, re.IGNORECASE)
            if m:
                table_name = m.group(1)
        elif first_word == "DROP":
            m = re.search(r"\bTABLE\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_]+)", clean_q, re.IGNORECASE)
            if m:
                table_name = m.group(1)

        cmd_type = f"DDL_{first_word}" if is_ddl else first_word
        return cmd_type, table_name, is_ddl

    @staticmethod
    def _resolve_existing_table(cur: sqlite3.Cursor, table_name: str) -> Optional[str]:
        if not table_name or table_name == "unknown" or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table_name):
            return None
        row = cur.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?",
            (table_name,),
        ).fetchone()
        return row[0] if row else None

    def preview_sql(self, query: str, params: tuple = ()) -> SqlProxyDiff:
        cmd_type, table_name, is_destructive = self.parse_command(query)

        if is_destructive:
            return SqlProxyDiff(
                query=query,
                command_type=cmd_type,
                target_table=table_name,
                is_destructive_ddl=True,
                rows_affected=0,
                before_records=[],
                after_records=[],
                inverse_sql=[],
            )

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        savepoint = "sp_sql_proxy_dryrun"

        try:
            # Capture before rows
            before_rows = []
            resolved_before = self._resolve_existing_table(cur, table_name)
            if resolved_before is not None:
                safe_before = resolved_before.replace('"', '""')
                # Identifier validated by regex and sqlite_master allowlist above.
                cur.execute(f'SELECT * FROM "{safe_before}"')  # nosec B608
                before_rows = [dict(r) for r in cur.fetchall()]

            cur.execute(f"SAVEPOINT {savepoint}")
            cur.execute(query, params)
            rows_affected = cur.rowcount

            # Capture after rows
            after_rows = []
            resolved_after = self._resolve_existing_table(cur, table_name)
            if resolved_after is not None:
                safe_after = resolved_after.replace('"', '""')
                # Identifier validated by regex and sqlite_master allowlist above.
                cur.execute(f'SELECT * FROM "{safe_after}"')  # nosec B608
                after_rows = [dict(r) for r in cur.fetchall()]

            # Compute inverse SQL
            inverse_sql: list[str] = []
            if cmd_type == "INSERT" and table_name != "unknown":
                # Find new ids
                before_ids = {r.get("id") for r in before_rows if "id" in r}
                for r in after_rows:
                    if r.get("id") not in before_ids:
                        inverse_sql.append(f"DELETE FROM {table_name} WHERE id = '{r.get('id')}';")
            elif cmd_type == "UPDATE" and table_name != "unknown":
                after_by_id = {r.get("id"): r for r in after_rows if "id" in r}
                for r in before_rows:
                    pk = r.get("id")
                    if pk in after_by_id and after_by_id[pk] != r:
                        set_c = [f"{k} = {repr(v)}" for k, v in r.items() if k != "id"]
                        if set_c:
                            inverse_sql.append(f"UPDATE {table_name} SET {', '.join(set_c)} WHERE id = '{pk}';")
            elif cmd_type == "DELETE" and table_name != "unknown":
                after_ids = {r.get("id") for r in after_rows if "id" in r}
                for r in before_rows:
                    if r.get("id") not in after_ids:
                        cols = ", ".join(r.keys())
                        vals = ", ".join(repr(v) for v in r.values())
                        inverse_sql.append(f"INSERT INTO {table_name} ({cols}) VALUES ({vals});")

            cur.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
            cur.execute(f"RELEASE SAVEPOINT {savepoint}")

            return SqlProxyDiff(
                query=query,
                command_type=cmd_type,
                target_table=table_name,
                is_destructive_ddl=False,
                rows_affected=rows_affected if rows_affected >= 0 else len(after_rows) - len(before_rows),
                before_records=before_rows,
                after_records=after_rows,
                inverse_sql=inverse_sql,
            )
        finally:
            conn.close()
