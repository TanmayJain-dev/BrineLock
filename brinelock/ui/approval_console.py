"""
Agent-Sentinel: Interactive Human-In-The-Loop Approval Console

Manages pending Class C approval requests, presents rich diff previews,
and mints cryptographically signed HITL approval tokens upon human operator authorization.
"""

from __future__ import annotations
import time
import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from brinelock.core.capabilities import CapabilityAuthority


console = Console()


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


ALLOWED_APPROVAL_TRANSITIONS: dict[ApprovalStatus, set[ApprovalStatus]] = {
    ApprovalStatus.PENDING: {ApprovalStatus.APPROVED, ApprovalStatus.REJECTED, ApprovalStatus.EXPIRED},
    ApprovalStatus.APPROVED: set(),
    ApprovalStatus.REJECTED: set(),
    ApprovalStatus.EXPIRED: set(),
}


@dataclass
class PendingApprovalRequest:
    request_id: str
    tool_name: str
    arguments: dict[str, Any]
    state_diff: dict[str, Any]
    agent_id: str
    timestamp: float = field(default_factory=time.time)
    status: ApprovalStatus = ApprovalStatus.PENDING
    rejection_reason: Optional[str] = None
    approval_token: Optional[str] = None

    def transition_to(self, new_status: ApprovalStatus) -> None:
        current = ApprovalStatus(self.status)
        if new_status not in ALLOWED_APPROVAL_TRANSITIONS[current]:
            raise ValueError(
                f"Invalid approval state transition for '{self.request_id}': {current.value} -> {new_status.value}"
            )
        self.status = new_status

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value if isinstance(self.status, ApprovalStatus) else str(self.status)
        return d


class ApprovalConsoleManager:
    """
    Queue manager for pending Class C (Strictly Irreversible) action approvals.
    """

    def __init__(self, authority: CapabilityAuthority):
        self.authority = authority
        self._requests: dict[str, PendingApprovalRequest] = {}

    def queue_request(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        state_diff: dict[str, Any],
        agent_id: str,
    ) -> PendingApprovalRequest:
        req_id = f"req_{uuid.uuid4().hex[:16]}"
        req = PendingApprovalRequest(
            request_id=req_id,
            tool_name=tool_name,
            arguments=arguments,
            state_diff=state_diff,
            agent_id=agent_id,
        )
        self._requests[req_id] = req
        return req

    def get_request(self, request_id: str) -> Optional[PendingApprovalRequest]:
        return self._requests.get(request_id)

    def list_pending(self) -> list[PendingApprovalRequest]:
        return [r for r in self._requests.values() if r.status == ApprovalStatus.PENDING]

    def approve_request(
        self,
        request_id: str,
        operator_id: str = "security_lead",
        ttl_seconds: float = 300.0,
    ) -> str:
        """
        Approves the request and generates a cryptographically signed one-time HITL token.
        """
        req = self._requests.get(request_id)
        if not req:
            raise KeyError(f"Approval request '{request_id}' not found")
        if req.status != ApprovalStatus.PENDING:
            raise ValueError(f"Request '{request_id}' is already {req.status.value}")

        approval_token = self.authority.mint_hitl_approval(
            tool_name=req.tool_name,
            arguments=req.arguments,
            operator_id=operator_id,
            ttl_seconds=ttl_seconds,
        )

        req.transition_to(ApprovalStatus.APPROVED)
        req.approval_token = approval_token
        return approval_token

    def reject_request(self, request_id: str, reason: str = "Rejected by operator"):
        req = self._requests.get(request_id)
        if not req:
            raise KeyError(f"Approval request '{request_id}' not found")
        req.transition_to(ApprovalStatus.REJECTED)
        req.rejection_reason = reason

    def render_request_panel(self, request_id: str):
        req = self._requests.get(request_id)
        if not req:
            return

        table = Table(title=f"[bold red]Class C Approval Review: {req.request_id}[/bold red]", border_style="red")
        table.add_column("Property", style="bold cyan")
        table.add_column("Value", style="white")

        table.add_row("Tool Name", req.tool_name)
        table.add_row("Agent ID", req.agent_id)
        table.add_row("Status", f"[bold yellow]{req.status}[/bold yellow]")
        table.add_row("Arguments", str(req.arguments))
        table.add_row("Diff Summary", req.state_diff.get("diff_summary", "N/A"))

        console.print(table)
