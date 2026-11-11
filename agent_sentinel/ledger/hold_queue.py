"""
Agent-Sentinel: R2 Hold Queue (Undo Window & Delayable Commits)

Implements the "Undo Send" pattern for autonomous AI agents.
Delayable R2 actions (such as sending emails, posting webhooks, or scheduling payments)
sit in a cancelable hold queue for an undo window before final execution.
"""

from __future__ import annotations
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Optional


@dataclass
class HoldItem:
    hold_id: str
    tool_name: str
    arguments: dict[str, Any]
    token_id: str
    agent_id: str
    created_at: float = field(default_factory=time.time)
    undo_window_seconds: float = 10.0
    status: str = "HELD"  # "HELD", "RELEASED", "CANCELED"
    execution_result: Optional[Any] = None

    @property
    def is_expired(self) -> bool:
        return time.time() >= (self.created_at + self.undo_window_seconds)

    @property
    def seconds_remaining(self) -> float:
        return max(0.0, (self.created_at + self.undo_window_seconds) - time.time())

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "seconds_remaining": self.seconds_remaining,
            "is_expired": self.is_expired,
        }


class HoldQueue:
    """
    Queue managing delayable R2 agent operations with cancelable undo windows.
    """

    def __init__(self, default_undo_window: float = 10.0):
        self.default_undo_window = default_undo_window
        self._queue: dict[str, HoldItem] = {}

    def hold(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        token_id: str,
        agent_id: str,
        undo_window_seconds: Optional[float] = None,
    ) -> HoldItem:
        """
        Enqueues an R2 action and starts the countdown timer.
        """
        window = undo_window_seconds if undo_window_seconds is not None else self.default_undo_window
        hold_id = f"hold_{uuid.uuid4().hex[:8]}"

        item = HoldItem(
            hold_id=hold_id,
            tool_name=tool_name,
            arguments=arguments,
            token_id=token_id,
            agent_id=agent_id,
            undo_window_seconds=window,
        )
        self._queue[hold_id] = item
        return item

    def cancel(self, hold_id: str) -> bool:
        """
        Cancels the action during its undo window. Prevents external execution.
        """
        item = self._queue.get(hold_id)
        if not item:
            raise KeyError(f"Hold item '{hold_id}' not found")
        if item.status != "HELD":
            raise ValueError(f"Hold item '{hold_id}' is already {item.status}")

        item.status = "CANCELED"
        return True

    def release(self, hold_id: str, executor: Callable[..., Any]) -> Any:
        """
        Releases and executes the held action.
        """
        item = self._queue.get(hold_id)
        if not item:
            raise KeyError(f"Hold item '{hold_id}' not found")
        if item.status == "CANCELED":
            raise ValueError(f"Cannot release hold item '{hold_id}': action was canceled by user")

        result = executor(**item.arguments)
        item.status = "RELEASED"
        item.execution_result = result
        return result

    def list_held(self) -> list[HoldItem]:
        return [i for i in self._queue.values() if i.status == "HELD"]
