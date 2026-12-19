"""
BrineLock: Execution-Boundary Security & Zero-Config Session API

Ultra-simple, developer-friendly interface designed for rapid prototyping with LLMs
and customizable user and organization tool guardrails.
Gives operators 1-line decorators, context managers, and instant 1-click rollback:
    from brinelock.vibe import guard, protect, undo, cancel_held
"""

from __future__ import annotations
import hashlib
import os
from contextlib import contextmanager
from typing import Any, Callable, Optional

from brinelock.gateway.gateway import SentinelGateway, GatewayExecutionResult
from brinelock.core.capabilities import CapabilityAuthority, CapabilityToken, Caveat
from brinelock.core.secret_shield import SecretShield
from brinelock.core.taxonomy import ActionClass
from brinelock.core.policy_studio import PolicyStudio
from brinelock.shadow.cow_fs import CowFilesystem
from brinelock.shadow.fs_shadow import FilesystemShadow
from brinelock.shadow.runner import ShadowRunner
from brinelock.ledger.action_ledger import ActionLedger
from brinelock.ledger.hold_queue import HoldQueue, HoldItem


class VibeSession:
    """
    Active protected session context for autonomous agent workflows.
    """

    def __init__(
        self,
        workspace: str = ".",
        subject: str = "vibe_developer_agent",
        allowed_tools: Optional[list[str]] = None,
        auto_shadow: bool = True,
        shield_secrets: bool = True,
        default_undo_window: float = 10.0,
        policy_profile_id: str = "personal_default",
        root_secret: Optional[bytes] = None,
    ):
        self.workspace = os.path.abspath(workspace)
        self.subject = subject
        self.shield_secrets = shield_secrets
        self.secret_shield = SecretShield() if shield_secrets else None

        self.authority = CapabilityAuthority(root_secret=root_secret)
        self.ledger = ActionLedger()
        self.hold_queue = HoldQueue(default_undo_window=default_undo_window)
        self.policy_studio = PolicyStudio(default_profile_id=policy_profile_id)

        # Virtual sandboxes
        self.cow_fs = CowFilesystem(lower_dir=self.workspace)
        self.fs_shadow = FilesystemShadow(workspace_root=self.workspace)
        self.shadow_runner = ShadowRunner(fs_shadow=self.fs_shadow)

        self.gateway = SentinelGateway(
            authority=self.authority,
            shadow_runner=self.shadow_runner,
            ledger=self.ledger,
            hold_queue=self.hold_queue,
            policy_studio=self.policy_studio,
        )

        self._register_default_tools()

        # Auto-mint session token with all standard tools
        all_tools = allowed_tools or [
            "write_file", "edit_file", "read_file", "delete_file",
            "run_sql", "execute_task", "send_external_refund",
            "verify_evidence_hash", "parse_pcap_traffic", "query_cdr_database",
            "log_case_notes", "dispatch_internal_alert", "send_statutory_notice_sec94",
            "freeze_suspect_account", "delete_evidence_log"
        ]
        self.active_token = self.authority.mint_root_token(
            subject=self.subject,
            allowed_tools=all_tools,
            caveats=[Caveat.path_prefix("path", self.workspace)],
            ttl_seconds=7200,
        )

    def _register_default_tools(self):
        # Developer Workspace Tools
        def _resolve_safe_workspace_path(path: str) -> str:
            ws_real = os.path.realpath(self.workspace)
            candidate = path if os.path.isabs(path) else os.path.join(ws_real, path)
            target_real = os.path.realpath(candidate)
            try:
                common = os.path.commonpath([ws_real, target_real])
            except ValueError:
                common = ""
            if common != ws_real:
                from brinelock.core.exceptions import CapabilityCaveatViolationError
                raise CapabilityCaveatViolationError(
                    self.active_token.token_id if self.active_token else "unknown",
                    f"Path traversal blocked: '{path}' resolves outside workspace '{self.workspace}'",
                )
            return target_real

        def default_write_file(path: str, content: str = ""):
            full_path = _resolve_safe_workspace_path(path)
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            with open(full_path, "w", encoding="utf-8") as f:
                f.write(content)
            return f"Wrote {len(content)} bytes to {os.path.relpath(full_path, os.path.realpath(self.workspace))}"

        def default_read_file(path: str):
            full_path = _resolve_safe_workspace_path(path)
            with open(full_path, "r", encoding="utf-8") as f:
                return f.read()

        def default_delete_file(path: str):
            full_path = _resolve_safe_workspace_path(path)
            if os.path.exists(full_path):
                os.remove(full_path)
            return f"Deleted {path}"

        def default_refund(customer_id: int = 101, amount: float = 0.0, **kw):
            return f"Issued refund of ${amount:.2f} to customer #{customer_id}"

        self.gateway.register_tool("write_file", default_write_file, ActionClass.R1_REVERSIBLE, shadow_type="filesystem")
        self.gateway.register_tool("edit_file", default_write_file, ActionClass.R1_REVERSIBLE, shadow_type="filesystem")
        self.gateway.register_tool("read_file", default_read_file, ActionClass.R0_READ_ONLY, shadow_type="none")
        self.gateway.register_tool("delete_file", default_delete_file, ActionClass.R1_REVERSIBLE, shadow_type="filesystem")
        self.gateway.register_tool("send_external_refund", default_refund, ActionClass.R3_IRREVERSIBLE, shadow_type="api")


    def run(
        self,
        tool_name: str,
        hitl_approval_token: Optional[str] = None,
        hold_r2: bool = False,
        **arguments: Any,
    ) -> GatewayExecutionResult:
        norm_args = dict(arguments)
        for k, v in norm_args.items():
            if k in ("path", "file_path", "filepath") and isinstance(v, str) and not os.path.isabs(v):
                norm_args[k] = os.path.normpath(os.path.join(self.workspace, v))

        if self.secret_shield:
            self.secret_shield.check_tool_access(tool_name, norm_args)

        return self.gateway.execute(
            token=self.active_token,
            tool_name=tool_name,
            arguments=norm_args,
            hitl_approval_token=hitl_approval_token,
            hold_r2=hold_r2,
        )

    def undo(self, steps: int = 1) -> list[int]:
        entries = self.ledger.get_entries()
        committed_entries = [e for e in entries if e.status == "COMMITTED"]
        target_entries = committed_entries[-steps:]

        rolled_back_ids = []
        for e in reversed(target_entries):
            success = self.ledger.rollback_entry(e.entry_id)
            if success:
                rolled_back_ids.append(e.entry_id)
        return rolled_back_ids

    def cancel_held(self, hold_id: str) -> bool:
        return self.hold_queue.cancel(hold_id)

    def list_held(self) -> list[HoldItem]:
        return self.hold_queue.list_held()

    def status(self) -> dict[str, Any]:
        entries = self.ledger.get_entries()
        return {
            "workspace": self.workspace,
            "subject": self.subject,
            "token_id": self.active_token.token_id,
            "allowed_tools": self.active_token.allowed_tools,
            "committed_actions": len(entries),
            "merkle_integrity": self.ledger.verify_integrity(),
            "held_actions": len(self.hold_queue.list_held()),
            "active_policy_profile": self.policy_studio.active_profile.name,
            "policy_profile_id": self.policy_studio.active_profile_id,
            "chain_of_custody_enabled": self.policy_studio.active_profile.chain_of_custody_enabled,
        }


_global_session: Optional[VibeSession] = None


def get_default_session() -> VibeSession:
    global _global_session
    if _global_session is None:
        _global_session = VibeSession()
    return _global_session


@contextmanager
def guard(
    workspace: str = ".",
    subject: str = "vibe_agent",
    allowed_tools: Optional[list[str]] = None,
    shield_secrets: bool = True,
    policy_profile_id: str = "personal_default",
):
    session = VibeSession(
        workspace=workspace,
        subject=subject,
        allowed_tools=allowed_tools,
        shield_secrets=shield_secrets,
        policy_profile_id=policy_profile_id,
    )
    try:
        yield session
    finally:
        pass


def protect(
    tool_name: Optional[str] = None,
    action_class: ActionClass = ActionClass.R1_REVERSIBLE,
    shadow_type: str = "filesystem",
):
    def decorator(fn: Callable[..., Any]):
        name = tool_name or fn.__name__
        session = get_default_session()

        session.gateway.register_tool(
            name=name,
            executor=fn,
            action_class=action_class,
            shadow_type=shadow_type,
        )

        def wrapper(*args, **kwargs):
            return session.run(name, **kwargs).output
        wrapper.__name__ = fn.__name__
        wrapper.__doc__ = fn.__doc__
        return wrapper
    return decorator


def undo(steps: int = 1) -> list[int]:
    session = get_default_session()
    return session.undo(steps=steps)


def cancel_held(hold_id: str) -> bool:
    session = get_default_session()
    return session.cancel_held(hold_id)
