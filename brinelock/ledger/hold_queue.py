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
from enum import Enum
from typing import Any, Callable, Optional


class HoldStatus(str, Enum):
    HELD = "HELD"
    RELEASED = "RELEASED"
    CANCELED = "CANCELED"


ALLOWED_HOLD_TRANSITIONS: dict[HoldStatus, set[HoldStatus]] = {
    HoldStatus.HELD: {HoldStatus.RELEASED, HoldStatus.CANCELED},
    HoldStatus.RELEASED: set(),
    HoldStatus.CANCELED: set(),
}


@dataclass
class HoldItem:
    hold_id: str
    tool_name: str
    arguments: dict[str, Any]
    token_id: str
    agent_id: str
    created_at: float = field(default_factory=time.time)
    undo_window_seconds: float = 10.0
    status: HoldStatus = HoldStatus.HELD
    execution_result: Optional[Any] = None

    def transition_to(self, new_status: HoldStatus) -> None:
        current = HoldStatus(self.status)
        if new_status not in ALLOWED_HOLD_TRANSITIONS[current]:
            raise ValueError(
                f"Invalid hold state transition for '{self.hold_id}': {current.value} -> {new_status.value}"
            )
        self.status = new_status

    @property
    def is_expired(self) -> bool:
        return time.time() >= (self.created_at + self.undo_window_seconds)

    @property
    def seconds_remaining(self) -> float:
        return max(0.0, (self.created_at + self.undo_window_seconds) - time.time())

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "status": self.status.value if isinstance(self.status, HoldStatus) else str(self.status),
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
        if item.status != HoldStatus.HELD:
            raise ValueError(f"Hold item '{hold_id}' is already {item.status.value}")

        item.transition_to(HoldStatus.CANCELED)
        return True

    def release(self, hold_id: str, executor: Callable[..., Any]) -> Any:
        """
        Releases and executes the held action.
        """
        item = self._queue.get(hold_id)
        if not item:
            raise KeyError(f"Hold item '{hold_id}' not found")
        if item.status == HoldStatus.CANCELED:
            raise ValueError(f"Cannot release hold item '{hold_id}': action was canceled by user")
        if item.status != HoldStatus.HELD:
            raise ValueError(f"Cannot release hold item '{hold_id}': status is {item.status.value}")

        item.transition_to(HoldStatus.RELEASED)
        result = executor(**item.arguments)
        item.execution_result = result
        return result

    def list_held(self) -> list[HoldItem]:
        return [i for i in self._queue.values() if i.status == HoldStatus.HELD]
