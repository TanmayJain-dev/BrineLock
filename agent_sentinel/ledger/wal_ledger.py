"""
Agent-Sentinel: Write-Ahead Log (WAL) & Persistent Saga State Machine

Ensures atomic crash recovery, idempotent executions, and structured Saga compensations
backed by SQLite persistence and real-time Sparse Merkle Tree state commitments.
"""

from __future__ import annotations
import json
import sqlite3
import time
from dataclasses import dataclass, asdict
from enum import Enum
from typing import Any, Callable, Optional

from agent_sentinel.core.taxonomy import ActionClass
from agent_sentinel.core.exceptions import CompensationError, IrreversibleActionError
from agent_sentinel.ledger.sparse_merkle_tree import SparseMerkleTree, MerkleProof


class SagaStatus(str, Enum):
    PROPOSED = "PROPOSED"
    COMMITTED = "COMMITTED"
    COMPENSATING = "COMPENSATING"
    COMPENSATED = "COMPENSATED"
    MANUAL_INTERVENTION = "MANUAL_INTERVENTION"
    IRREVERSIBLE = "IRREVERSIBLE"


@dataclass
class WalEntry:
    entry_id: int
    timestamp: float
    token_id: str
    agent_id: str
    tool_name: str
    arguments: dict[str, Any]
    action_class: str
    state_diff: dict[str, Any]
    status: SagaStatus
    compensation_handler: Optional[str]
    compensation_args: Optional[dict[str, Any]]
    idempotency_key: str
    merkle_leaf_hash: str
    retry_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


class WalActionLedger:
    """
    Production-grade SQLite-backed Write-Ahead Log and Saga orchestrator.
    """

    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path
        self.smt = SparseMerkleTree(depth=16)
        self._compensators: dict[str, Callable[[dict[str, Any]], bool]] = {}
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS wal_entries (
                entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL,
                token_id TEXT,
                agent_id TEXT,
                tool_name TEXT,
                arguments TEXT,
                action_class TEXT,
                state_diff TEXT,
                status TEXT,
                compensation_handler TEXT,
                compensation_args TEXT,
                idempotency_key TEXT UNIQUE,
                merkle_leaf_hash TEXT,
                retry_count INTEGER DEFAULT 0
            )
        """)
        conn.commit()
        conn.close()

    def register_compensator(self, name: str, handler_fn: Callable[[dict[str, Any]], bool]):
        self._compensators[name] = handler_fn

    def propose_action(
        self,
        token_id: str,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        action_class: ActionClass,
        state_diff: dict[str, Any],
        compensation_handler: Optional[str] = None,
        compensation_args: Optional[dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> int:
        """
        Records the proposed action in the WAL BEFORE executing the real tool action.
        """
        now = time.time()
        ikey = idempotency_key or f"ik_{token_id}_{now}_{tool_name}"
        initial_status = SagaStatus.PROPOSED.value

        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO wal_entries (
                timestamp, token_id, agent_id, tool_name, arguments,
                action_class, state_diff, status, compensation_handler,
                compensation_args, idempotency_key, merkle_leaf_hash, retry_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            now, token_id, agent_id, tool_name, json.dumps(arguments),
            action_class.value if isinstance(action_class, ActionClass) else action_class,
            json.dumps(state_diff), initial_status, compensation_handler,
            json.dumps(compensation_args) if compensation_args else None,
            ikey, "", 0
        ))
        entry_id = cur.lastrowid
        conn.commit()
        conn.close()
        return entry_id

    def commit_action(self, entry_id: int) -> WalEntry:
        """
        Marks the action as COMMITTED after successful tool execution and updates the SMT.
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute("SELECT * FROM wal_entries WHERE entry_id = ?", (entry_id,))
        row = cur.fetchone()
        if not row:
            conn.close()
            raise KeyError(f"WAL entry #{entry_id} not found")

        aclass = row["action_class"]
        status = SagaStatus.IRREVERSIBLE.value if aclass == ActionClass.CLASS_C_IRREVERSIBLE.value else SagaStatus.COMMITTED.value

        # Insert into SMT
        leaf_hash = self.smt.insert(entry_id, {
            "entry_id": entry_id,
            "tool_name": row["tool_name"],
            "arguments": row["arguments"],
            "timestamp": row["timestamp"],
            "status": status,
        })

        cur.execute("""
            UPDATE wal_entries
            SET status = ?, merkle_leaf_hash = ?
            WHERE entry_id = ?
        """, (status, leaf_hash, entry_id))
        conn.commit()

        cur.execute("SELECT * FROM wal_entries WHERE entry_id = ?", (entry_id,))
        updated = cur.fetchone()
        conn.close()

        return self._row_to_entry(updated)

    def compensate_action(self, entry_id: int, max_retries: int = 3) -> bool:
        """
        Executes the registered Saga compensator for this entry.
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT * FROM wal_entries WHERE entry_id = ?", (entry_id,))
        row = cur.fetchone()

        if not row:
            conn.close()
            raise CompensationError(f"WAL entry #{entry_id} not found")

        if row["action_class"] == ActionClass.CLASS_C_IRREVERSIBLE.value:
            conn.close()
            raise IrreversibleActionError(f"Entry #{entry_id} is CLASS_C_IRREVERSIBLE. Cannot compensate.")

        if row["status"] == SagaStatus.COMPENSATED.value:
            conn.close()
            return True

        handler_name = row["compensation_handler"]
        if not handler_name or handler_name not in self._compensators:
            cur.execute("UPDATE wal_entries SET status = ? WHERE entry_id = ?", (SagaStatus.MANUAL_INTERVENTION.value, entry_id))
            conn.commit()
            conn.close()
            raise CompensationError(f"Compensation handler '{handler_name}' not registered")

        # Mark COMPENSATING
        cur.execute("UPDATE wal_entries SET status = ? WHERE entry_id = ?", (SagaStatus.COMPENSATING.value, entry_id))
        conn.commit()

        handler_fn = self._compensators[handler_name]
        c_args = json.loads(row["compensation_args"]) if row["compensation_args"] else {}

        success = False
        retries = row["retry_count"]

        try:
            success = handler_fn(c_args)
        except Exception:
            success = False

        if success:
            cur.execute("UPDATE wal_entries SET status = ? WHERE entry_id = ?", (SagaStatus.COMPENSATED.value, entry_id))
            conn.commit()
            conn.close()
            return True
        else:
            retries += 1
            if retries >= max_retries:
                new_status = SagaStatus.MANUAL_INTERVENTION.value
            else:
                new_status = SagaStatus.COMMITTED.value

            cur.execute("UPDATE wal_entries SET status = ?, retry_count = ? WHERE entry_id = ?", (new_status, retries, entry_id))
            conn.commit()
            conn.close()
            return False

    def get_merkle_root(self) -> str:
        return self.smt.get_root()

    def get_inclusion_proof(self, entry_id: int) -> MerkleProof:
        return self.smt.generate_proof(entry_id)

    def _row_to_entry(self, row: sqlite3.Row) -> WalEntry:
        return WalEntry(
            entry_id=row["entry_id"],
            timestamp=row["timestamp"],
            token_id=row["token_id"],
            agent_id=row["agent_id"],
            tool_name=row["tool_name"],
            arguments=json.loads(row["arguments"]),
            action_class=row["action_class"],
            state_diff=json.loads(row["state_diff"]),
            status=SagaStatus(row["status"]),
            compensation_handler=row["compensation_handler"],
            compensation_args=json.loads(row["compensation_args"]) if row["compensation_args"] else None,
            idempotency_key=row["idempotency_key"],
            merkle_leaf_hash=row["merkle_leaf_hash"],
            retry_count=row["retry_count"],
        )
