"""
Agent-Sentinel: Gateway Middleware & Policy Enforcement Shim

The deterministic core gateway intercepting every autonomous AI agent tool call.
Enforces:
1. Cryptographic O-Cap verification & caveat attenuation
2. Shadow-world virtual dry-run state diff generation
3. Action classification & mandatory Human-In-The-Loop gate for Class C
4. Append-only action ledgering with Saga compensation hooks
"""

from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Any, Callable, Optional

from agent_sentinel.core.capabilities import (
    CapabilityToken,
    CapabilityAuthority,
)
from agent_sentinel.core.taxonomy import (
    ActionClass,
    ToolMetadata,
    ActionTaxonomyRegistry,
)
from agent_sentinel.core.exceptions import (
    HumanApprovalRequiredException,
    SentinelError,
)
from agent_sentinel.shadow.runner import ShadowRunner, StateDiff
from agent_sentinel.ledger.action_ledger import ActionLedger, LedgerEntry


@dataclass
class GatewayExecutionResult:
    success: bool
    output: Any
    state_diff: StateDiff
    ledger_entry: Optional[LedgerEntry] = None
    audit_notes: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "output": self.output,
            "state_diff": self.state_diff.to_dict(),
            "ledger_entry": self.ledger_entry.to_dict() if self.ledger_entry else None,
            "audit_notes": self.audit_notes,
        }


class SentinelGateway:
    """
    Main Agent-Sentinel Middleware Gateway.
    """

    def __init__(
        self,
        authority: Optional[CapabilityAuthority] = None,
        taxonomy: Optional[ActionTaxonomyRegistry] = None,
        shadow_runner: Optional[ShadowRunner] = None,
        ledger: Optional[ActionLedger] = None,
    ):
        self.authority = authority or CapabilityAuthority()
        self.taxonomy = taxonomy or ActionTaxonomyRegistry()
        self.shadow_runner = shadow_runner or ShadowRunner()
        self.ledger = ledger or ActionLedger()
        self._tool_executors: dict[str, Callable[..., Any]] = {}
        self._tool_invocation_counts: dict[str, int] = {}

    def register_tool(
        self,
        name: str,
        executor: Callable[..., Any],
        action_class: ActionClass,
        description: str = "",
        shadow_type: str = "none",
        compensation_handler: Optional[str] = None,
    ) -> ToolMetadata:
        """
        Registers a tool and its implementation with Sentinel.
        """
        self._tool_executors[name] = executor
        return self.taxonomy.register(
            tool_name=name,
            action_class=action_class,
            description=description,
            shadow_type=shadow_type,
            compensation_handler=compensation_handler,
        )

    def preview(
        self,
        token: CapabilityToken,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> StateDiff:
        """
        Executes a dry-run preview of a proposed tool call.
        Verifies capability authorization and generates a StateDiff without mutating real resources.
        """
        tool_meta = self.taxonomy.classify_or_default(tool_name)
        inv_count = self._tool_invocation_counts.get(tool_name, 0) + 1

        # 1. Deterministic capability check
        self.authority.verify_token(
            token=token,
            tool_name=tool_name,
            arguments=arguments,
            invocation_count=inv_count,
        )

        # 2. Virtual shadow dry-run preview
        return self.shadow_runner.preview_tool_execution(
            tool_name=tool_name,
            arguments=arguments,
            metadata=tool_meta,
        )

    def execute(
        self,
        token: CapabilityToken,
        tool_name: str,
        arguments: dict[str, Any],
        hitl_approval_token: Optional[str] = None,
    ) -> GatewayExecutionResult:
        """
        Interprets, authorizes, previews, gates, and safely executes a tool call.
        """
        tool_meta = self.taxonomy.classify_or_default(tool_name)
        self._tool_invocation_counts[tool_name] = self._tool_invocation_counts.get(tool_name, 0) + 1
        inv_count = self._tool_invocation_counts[tool_name]

        # Step 1: Deterministic Capability & Caveat Verification outside the LLM
        self.authority.verify_token(
            token=token,
            tool_name=tool_name,
            arguments=arguments,
            invocation_count=inv_count,
        )

        # Step 2: Shadow-World Virtual Preview & State Diff
        state_diff = self.shadow_runner.preview_tool_execution(
            tool_name=tool_name,
            arguments=arguments,
            metadata=tool_meta,
        )

        # Step 3: Action Classification Gate (HITL enforcement for Class C)
        if tool_meta.action_class == ActionClass.CLASS_C_IRREVERSIBLE:
            if not hitl_approval_token or not self.authority.verify_hitl_approval(hitl_approval_token, tool_name, arguments):
                raise HumanApprovalRequiredException(
                    tool_name=tool_name,
                    action_class=tool_meta.action_class.value,
                    state_diff=state_diff.to_dict(),
                    prompt=(
                        f"CRITICAL: Tool '{tool_name}' is classified as CLASS_C_IRREVERSIBLE. "
                        f"Diff: {state_diff.diff_summary}. "
                        f"Execution is halted until an authorized human clearance token is supplied."
                    ),
                )

        # Step 4: Real System Execution
        if tool_name not in self._tool_executors:
            raise SentinelError(f"No execution handler registered for tool '{tool_name}'")

        executor_fn = self._tool_executors[tool_name]
        try:
            output = executor_fn(**arguments)
        except Exception as e:
            raise SentinelError(f"Tool execution failed for '{tool_name}': {str(e)}") from e

        # Step 5: Append-Only Ledgering & Saga Compensation Hook Registration
        compensation_handler = tool_meta.compensation_handler
        compensation_args: Optional[dict[str, Any]] = None

        if tool_meta.action_class == ActionClass.CLASS_A_REVERSIBLE:
            if state_diff.shadow_type == "filesystem" and state_diff.fs_diff:
                compensation_handler = "BUILTIN_FS_COMPENSATOR"
                compensation_args = state_diff.fs_diff.inverse_action
            elif state_diff.shadow_type == "database" and state_diff.db_diff:
                compensation_handler = "BUILTIN_DB_COMPENSATOR"
                compensation_args = {
                    "db_path": state_diff.db_diff.database_path,
                    "inverse_sql": state_diff.db_diff.inverse_sql,
                }
        elif tool_meta.action_class == ActionClass.CLASS_B_COMPENSATABLE:
            # For Class B, pass the tool arguments or specific compensation payload
            compensation_args = {"tool_name": tool_name, "arguments": arguments, "execution_output": output}

        ledger_entry = self.ledger.record_action(
            token_id=token.token_id,
            agent_id=token.subject,
            tool_name=tool_name,
            arguments=arguments,
            action_class=tool_meta.action_class,
            state_diff=state_diff.to_dict(),
            compensation_handler=compensation_handler,
            compensation_args=compensation_args,
        )

        return GatewayExecutionResult(
            success=True,
            output=output,
            state_diff=state_diff,
            ledger_entry=ledger_entry,
        )
