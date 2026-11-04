"""
Agent-Sentinel: Database Shadow Sandbox (SQLite Savepoints & State Diffs)

Provides zero-latency database dry-run simulation using transaction savepoints.
Captures modified rows, computes row-level diffs, and generates deterministic
inverse SQL statements for Class A rollbacks.
"""

from __future__ import annotations
import sqlite3
import json
from dataclasses import dataclass, asdict
from typing import Any, Optional


@dataclass
class DbDiff:
    database_path: str
    table_name: str
    operation: str  # "INSERT", "UPDATE", "DELETE", "CUSTOM"
    rows_affected: int
    before_state: list[dict[str, Any]]
    after_state: list[dict[str, Any]]
    inverse_sql: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class DatabaseShadow:
    """
    Lightweight virtual database sandbox.
    Uses SQLite SAVEPOINTs to simulate mutations, inspect row diffs,
    and unconditionally ROLLBACK to ensure zero production side effects during preview.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def preview_mutation(
        self,
        table_name: str,
        operation: str,
        query: str,
        params: tuple = (),
        pk_column: str = "id",
    ) -> DbDiff:
        """
        Executes a dry-run mutation using an explicit SAVEPOINT and captures row diffs.
        Unconditionally rolls back before returning.
        """
        conn = self._get_connection()
        savepoint_name = "sentinel_dry_run_sp"

        try:
            # 1. Capture before state of table
            cursor = conn.cursor()
            try:
                cursor.execute(f"SELECT * FROM {table_name}")
                before_rows = [dict(row) for row in cursor.fetchall()]
            except sqlite3.OperationalError:
                before_rows = []

            # 2. Begin savepoint
            cursor.execute(f"SAVEPOINT {savepoint_name}")

            # 3. Execute proposed mutation in shadow
            cursor.execute(query, params)
            rows_affected = cursor.rowcount

            # 4. Capture after state
            try:
                cursor.execute(f"SELECT * FROM {table_name}")
                after_rows = [dict(row) for row in cursor.fetchall()]
            except sqlite3.OperationalError:
                after_rows = []

            # 5. Compute inverse SQL
            inverse_sql: list[str] = []
            op_upper = operation.upper()

            if op_upper == "INSERT":
                # Inverse is delete the newly added rows
                before_ids = {r.get(pk_column) for r in before_rows if pk_column in r}
                for r in after_rows:
                    pk_val = r.get(pk_column)
                    if pk_val not in before_ids:
                        inverse_sql.append(f"DELETE FROM {table_name} WHERE {pk_column} = '{pk_val}';")

            elif op_upper == "UPDATE":
                # Inverse is restore the old values for modified rows
                after_by_id = {r.get(pk_column): r for r in after_rows if pk_column in r}
                for r in before_rows:
                    pk_val = r.get(pk_column)
                    if pk_val in after_by_id and after_by_id[pk_val] != r:
                        set_clauses = [f"{k} = {repr(v)}" for k, v in r.items() if k != pk_column]
                        if set_clauses:
                            inverse_sql.append(f"UPDATE {table_name} SET {', '.join(set_clauses)} WHERE {pk_column} = '{pk_val}';")

            elif op_upper == "DELETE":
                # Inverse is re-insert the deleted rows
                after_ids = {r.get(pk_column) for r in after_rows if pk_column in r}
                for r in before_rows:
                    pk_val = r.get(pk_column)
                    if pk_val not in after_ids:
                        cols = ", ".join(r.keys())
                        vals = ", ".join(repr(v) for v in r.values())
                        inverse_sql.append(f"INSERT INTO {table_name} ({cols}) VALUES ({vals});")

            # 6. Unconditional rollback
            cursor.execute(f"ROLLBACK TO SAVEPOINT {savepoint_name}")
            cursor.execute(f"RELEASE SAVEPOINT {savepoint_name}")

            return DbDiff(
                database_path=self.db_path,
                table_name=table_name,
                operation=op_upper,
                rows_affected=rows_affected if rows_affected >= 0 else len(after_rows) - len(before_rows),
                before_state=before_rows,
                after_state=after_rows,
                inverse_sql=inverse_sql,
            )

        except Exception as e:
            try:
                conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint_name}")
            except Exception:
                pass
            raise e
        finally:
            conn.close()
