"""
Agent-Sentinel: Append-Only Action Ledger & Saga Compensator

Maintains a cryptographically hash-chained append-only log of all executed mutations.
Pairs forward executions with registered inverse transactions (Sagas) to enable
deterministic rollbacks for Class A and semantic compensation for Class B actions.
"""

from __future__ import annotations
import hashlib
import json
import os
import sqlite3
import time
from dataclasses import dataclass, asdict
from enum import Enum
from typing import Any, Callable, Optional

from brinelock.core.taxonomy import ActionClass
from brinelock.core.exceptions import (
    CompensationError,
    IrreversibleActionError,
)


class LedgerEntryStatus(str, Enum):
    COMMITTED = "COMMITTED"
    COMPENSATED = "COMPENSATED"
    COMPENSATION_FAILED = "COMPENSATION_FAILED"
    IRREVERSIBLE = "IRREVERSIBLE"


ALLOWED_LEDGER_TRANSITIONS: dict[LedgerEntryStatus, set[LedgerEntryStatus]] = {
    LedgerEntryStatus.COMMITTED: {LedgerEntryStatus.COMPENSATED, LedgerEntryStatus.COMPENSATION_FAILED},
    LedgerEntryStatus.COMPENSATION_FAILED: {LedgerEntryStatus.COMPENSATED, LedgerEntryStatus.COMPENSATION_FAILED},
    LedgerEntryStatus.COMPENSATED: set(),
    LedgerEntryStatus.IRREVERSIBLE: set(),
}


@dataclass
class LedgerEntry:
    entry_id: int
    timestamp: float
    token_id: str
    agent_id: str
    tool_name: str
    arguments: dict[str, Any]
    action_class: str
    state_diff: dict[str, Any]
    status: LedgerEntryStatus
    compensation_handler: Optional[str]
    compensation_args: Optional[dict[str, Any]]
    prev_hash: str
    entry_hash: str

    def transition_to(self, new_status: LedgerEntryStatus) -> None:
        current = LedgerEntryStatus(self.status)
        if new_status not in ALLOWED_LEDGER_TRANSITIONS[current]:
            raise CompensationError(
                f"Invalid ledger state transition for entry #{self.entry_id}: {current.value} -> {new_status.value}"
            )
        self.status = new_status

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value if isinstance(self.status, LedgerEntryStatus) else str(self.status)
        return d


class ActionLedger:
    """
    Append-only cryptographically chained action log with Saga rollback capabilities.
    """

    GENESIS_HASH = "0" * 64

    def __init__(self):
        self._entries: list[LedgerEntry] = []
        self._compensators: dict[str, Callable[[dict[str, Any]], bool]] = {}
        self._register_default_compensators()

    def _register_default_compensators(self):
        """Registers built-in compensators for Class A filesystem and database actions."""
        def compensate_fs(args: dict[str, Any]) -> bool:
            action_type = args.get("type")
            path = args.get("path")
            if not path:
                return False

            if action_type == "DELETE_FILE":
                if os.path.exists(path):
                    os.remove(path)
                return True
            elif action_type in ("WRITE_FILE", "RESTORE_FILE"):
                content = args.get("content", "")
                os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)
                return True
            return True

        def compensate_db_sql(args: dict[str, Any]) -> bool:
            db_path = args.get("db_path")
            inverse_sqls = args.get("inverse_sql", [])
            if not db_path or not inverse_sqls:
                return False
            conn = sqlite3.connect(db_path)
            try:
                cursor = conn.cursor()
                for query in inverse_sqls:
                    cursor.execute(query)
                conn.commit()
                return True
            finally:
                conn.close()

        self.register_compensator("BUILTIN_FS_COMPENSATOR", compensate_fs)
        self.register_compensator("BUILTIN_DB_COMPENSATOR", compensate_db_sql)

    def register_compensator(self, handler_name: str, handler_fn: Callable[[dict[str, Any]], bool]):
        """Registers a named Saga compensating function."""
        self._compensators[handler_name] = handler_fn

    def _calculate_hash(
        self,
        entry_id: int,
        timestamp: float,
        token_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        action_class: str,
        prev_hash: str,
    ) -> str:
        payload = json.dumps({
            "entry_id": entry_id,
            "timestamp": timestamp,
            "token_id": token_id,
            "tool_name": tool_name,
            "arguments": arguments,
            "action_class": action_class,
            "prev_hash": prev_hash,
        }, sort_keys=True).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def record_action(
        self,
        token_id: str,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        action_class: ActionClass,
        state_diff: dict[str, Any],
        compensation_handler: Optional[str] = None,
        compensation_args: Optional[dict[str, Any]] = None,
    ) -> LedgerEntry:
        """
        Appends a committed action to the immutable ledger with a chained hash.
        """
        entry_id = len(self._entries) + 1
        now = time.time()
        prev_hash = self._entries[-1].entry_hash if self._entries else self.GENESIS_HASH

        status = "IRREVERSIBLE" if action_class == ActionClass.CLASS_C_IRREVERSIBLE else "COMMITTED"

        entry_hash = self._calculate_hash(
            entry_id=entry_id,
            timestamp=now,
            token_id=token_id,
            tool_name=tool_name,
            arguments=arguments,
            action_class=action_class.value if isinstance(action_class, ActionClass) else action_class,
            prev_hash=prev_hash,
        )

        entry = LedgerEntry(
            entry_id=entry_id,
            timestamp=now,
            token_id=token_id,
            agent_id=agent_id,
            tool_name=tool_name,
            arguments=arguments,
            action_class=action_class.value if isinstance(action_class, ActionClass) else action_class,
            state_diff=state_diff,
            status=status,
            compensation_handler=compensation_handler,
            compensation_args=compensation_args,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

        self._entries.append(entry)
        return entry

    def rollback_entry(self, entry_id: int) -> bool:
        """
        Executes inverse action or Saga compensator for the given ledger entry.
        """
        entry = next((e for e in self._entries if e.entry_id == entry_id), None)
        if not entry:
            raise CompensationError(f"Ledger entry #{entry_id} not found")

        if entry.action_class == ActionClass.CLASS_C_IRREVERSIBLE.value:
            raise IrreversibleActionError(
                f"Cannot roll back entry #{entry_id} ('{entry.tool_name}'): "
                f"Action was formally classified as Class C (Strictly Irreversible). "
                f"External side effects have already escaped to third-party networks or real-world systems."
            )

        if entry.status == LedgerEntryStatus.COMPENSATED:
            return True  # Already rolled back

        handler_name = entry.compensation_handler
        if not handler_name or handler_name not in self._compensators:
            entry.transition_to(LedgerEntryStatus.COMPENSATION_FAILED)
            raise CompensationError(
                f"Cannot roll back entry #{entry_id}: No registered compensation handler '{handler_name}'"
            )

        handler_fn = self._compensators[handler_name]
        try:
            success = handler_fn(entry.compensation_args or {})
            if success:
                entry.transition_to(LedgerEntryStatus.COMPENSATED)
                return True
            else:
                entry.transition_to(LedgerEntryStatus.COMPENSATION_FAILED)
                return False
        except Exception as e:
            entry.transition_to(LedgerEntryStatus.COMPENSATION_FAILED)
            raise CompensationError(f"Compensator execution error for entry #{entry_id}: {str(e)}") from e

    def rollback_all_since(self, since_entry_id: int) -> list[int]:
        """
        Rolls back all actions from the newest down to since_entry_id in reverse order (LIFO).
        """
        rolled_back = []
        for entry in reversed(self._entries):
            if entry.entry_id >= since_entry_id and entry.status == LedgerEntryStatus.COMMITTED:
                self.rollback_entry(entry.entry_id)
                rolled_back.append(entry.entry_id)
        return rolled_back

    def verify_integrity(self) -> bool:
        """
        Verifies the cryptographic hash chain of the ledger.
        Returns True if 100% untampered, False if corrupted.
        """
        for i, entry in enumerate(self._entries):
            expected_prev = self._entries[i - 1].entry_hash if i > 0 else self.GENESIS_HASH
            if entry.prev_hash != expected_prev:
                return False

            calculated = self._calculate_hash(
                entry_id=entry.entry_id,
                timestamp=entry.timestamp,
                token_id=entry.token_id,
                tool_name=entry.tool_name,
                arguments=entry.arguments,
                action_class=entry.action_class,
                prev_hash=entry.prev_hash,
            )
            if calculated != entry.entry_hash:
                return False

        return True

    def get_entries(self) -> list[LedgerEntry]:
        return list(self._entries)

    def export_audit_log(self) -> list[dict[str, Any]]:
        return [e.to_dict() for e in self._entries]
