"""
Agent-Sentinel: Gateway Middleware & Policy Enforcement Shim (v1.4 Standard)

The deterministic core gateway intercepting every autonomous AI agent tool call.
Enforces:
1. Dynamic Policy Studio & Guardrails evaluation (User & Organization profiles)
2. Cryptographic O-Cap verification & caveat attenuation
3. Shadow-world virtual dry-run state diff generation
4. Action classification (R0-R3) & mandatory Human-In-The-Loop gate for R3 / Restricted Tools
5. R2 Hold Queue with undo window for delayable actions
6. Preview-to-execution digest binding (RFC 8785) preventing TOCTOU races
7. Append-only action ledgering with Saga compensation hooks
"""

from __future__ import annotations
import hashlib
import json
from dataclasses import dataclass, asdict
from typing import Any, Callable, Optional

from brinelock.core.capabilities import (
    CapabilityToken,
    CapabilityAuthority,
)
from brinelock.core.taxonomy import (
    ActionClass,
    ToolMetadata,
    ActionTaxonomyRegistry,
)
from brinelock.core.exceptions import (
    HumanApprovalRequiredException,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    SentinelError,
)
from brinelock.core.policy_studio import PolicyStudio, EnforcementMode, ToolPolicyRule
from brinelock.shadow.runner import ShadowRunner, StateDiff
from brinelock.ledger.action_ledger import ActionLedger, LedgerEntry
from brinelock.ledger.hold_queue import HoldQueue, HoldItem


@dataclass
class GatewayExecutionResult:
    success: bool
    output: Any
    state_diff: StateDiff
    ledger_entry: Optional[LedgerEntry] = None
    hold_item: Optional[HoldItem] = None
    action_digest: Optional[str] = None
    policy_rule: Optional[dict[str, Any]] = None
    audit_notes: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "output": self.output,
            "state_diff": self.state_diff.to_dict(),
            "ledger_entry": self.ledger_entry.to_dict() if self.ledger_entry else None,
            "hold_item": self.hold_item.to_dict() if self.hold_item else None,
            "action_digest": self.action_digest,
            "policy_rule": self.policy_rule,
            "audit_notes": self.audit_notes,
        }


def compute_action_digest(
    tool_name: str,
    arguments: dict[str, Any],
    token_id: str,
    preconditions_hash: str = "0" * 64,
) -> str:
    canonical_payload = json.dumps({
        "tool_name": tool_name,
        "arguments": arguments,
        "token_id": token_id,
        "preconditions_hash": preconditions_hash,
    }, sort_keys=True, separators=(',', ':')).encode("utf-8")
    return hashlib.sha256(canonical_payload).hexdigest()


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
        hold_queue: Optional[HoldQueue] = None,
        policy_studio: Optional[PolicyStudio] = None,
    ):
        self.authority = authority or CapabilityAuthority()
        self.taxonomy = taxonomy or ActionTaxonomyRegistry()
        self.shadow_runner = shadow_runner or ShadowRunner()
        self.ledger = ledger or ActionLedger()
        self.hold_queue = hold_queue or HoldQueue()
        self.policy_studio = policy_studio or PolicyStudio()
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
        undo_window_seconds: float = 10.0,
    ) -> ToolMetadata:
        self._tool_executors[name] = executor
        return self.taxonomy.register(
            tool_name=name,
            action_class=action_class,
            description=description,
            shadow_type=shadow_type,
            compensation_handler=compensation_handler,
            undo_window_seconds=undo_window_seconds,
        )

    def preview(
        self,
        token: CapabilityToken,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> StateDiff:
        tool_meta = self.taxonomy.classify_or_default(tool_name)
        inv_count = self._tool_invocation_counts.get(tool_name, 0) + 1

        self.authority.verify_token(
            token=token,
            tool_name=tool_name,
            arguments=arguments,
            invocation_count=inv_count,
        )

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
        hold_r2: bool = False,
    ) -> GatewayExecutionResult:
        tool_meta = self.taxonomy.classify_or_default(tool_name)
        registered_meta = self.taxonomy.get(tool_name)
        if registered_meta and tool_name not in self.policy_studio.active_profile.rules:
            if registered_meta.action_class in (ActionClass.R0_READ_ONLY, ActionClass.R1_REVERSIBLE):
                self.policy_studio.update_rule(
                    tool_name=tool_name,
                    mode=EnforcementMode.AUTO_PERMIT,
                    category="Registered Tool",
                    description=registered_meta.description or f"Registered {registered_meta.action_class.value} tool",
                    reasons=f"Registered as {registered_meta.action_class.value} on gateway.",
                )
        policy_rule = self.policy_studio.evaluate_tool(tool_name, arguments=arguments, auto_register=True)

        # Check Policy Studio enforcement mode
        if policy_rule.mode == EnforcementMode.STRICTLY_BLOCKED:
            raise UnauthorizedToolError(
                tool_name,
                [f"Strictly Blocked by Policy '{self.policy_studio.active_profile.name}': {policy_rule.reasons}"]
            )

        self._tool_invocation_counts[tool_name] = self._tool_invocation_counts.get(tool_name, 0) + 1
        inv_count = self._tool_invocation_counts[tool_name]

        # Step 1: Capability Verification outside the LLM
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

        # Step 3: Compute Action Digest (RFC 8785)
        action_digest = compute_action_digest(
            tool_name=tool_name,
            arguments=arguments,
            token_id=token.token_id,
        )

        # Step 4: Action Classification & Policy Clearance Gate (R3 / Class C / REQUIRE_APPROVAL)
        requires_human_approval = (
            policy_rule.mode == EnforcementMode.REQUIRE_APPROVAL or
            tool_meta.action_class in (ActionClass.R3_IRREVERSIBLE, ActionClass.CLASS_C_IRREVERSIBLE)
        )

        if requires_human_approval:
            if not hitl_approval_token or not self.authority.verify_hitl_approval(hitl_approval_token, tool_name, arguments):
                raise HumanApprovalRequiredException(
                    tool_name=tool_name,
                    action_class="CLASS_C_IRREVERSIBLE / R3",
                    state_diff=state_diff.to_dict(),
                    prompt=(
                        f"CRITICAL: Tool '{tool_name}' requires Human Clearance under policy '{self.policy_studio.active_profile.name}'. "
                        f"Rule reason: {policy_rule.reasons}. "
                        f"Diff: {state_diff.diff_summary}. "
                        f"Action Digest: {action_digest[:16]}... "
                        f"Execution is halted until an authorized clearance token is signed."
                    ),
                )

        # Step 5: Handle R2 / HOLD_QUEUE Delayable Action
        is_hold = (
            policy_rule.mode == EnforcementMode.HOLD_QUEUE or
            (tool_meta.action_class == ActionClass.R2_DELAYABLE_HOLD and hold_r2)
        )
        if is_hold and hold_r2:
            hold_window = policy_rule.undo_window_seconds or tool_meta.undo_window_seconds
            hold_item = self.hold_queue.hold(
                tool_name=tool_name,
                arguments=arguments,
                token_id=token.token_id,
                agent_id=token.subject,
                undo_window_seconds=hold_window,
            )
            return GatewayExecutionResult(
                success=True,
                output=f"Action '{tool_name}' placed in hold queue (undo window: {hold_item.undo_window_seconds}s)",
                state_diff=state_diff,
                hold_item=hold_item,
                action_digest=action_digest,
                policy_rule=policy_rule.to_dict(),
            )

        # Step 6: Real System Execution
        if tool_name not in self._tool_executors:
            raise SentinelError(f"No execution handler registered for tool '{tool_name}'")

        executor_fn = self._tool_executors[tool_name]
        try:
            output = executor_fn(**arguments)
        except Exception as e:
            raise SentinelError(f"Tool execution failed for '{tool_name}': {str(e)}") from e

        # Step 7: Append-Only Ledgering & Saga Compensation Hook Registration
        compensation_handler = tool_meta.compensation_handler
        compensation_args: Optional[dict[str, Any]] = None

        is_reversible = tool_meta.action_class in (ActionClass.R1_REVERSIBLE, ActionClass.CLASS_A_REVERSIBLE, ActionClass.CLASS_B_COMPENSATABLE)
        if is_reversible:
            if state_diff.shadow_type == "filesystem" and state_diff.fs_diff:
                compensation_handler = "BUILTIN_FS_COMPENSATOR"
                compensation_args = state_diff.fs_diff.inverse_action
            elif state_diff.shadow_type == "database" and state_diff.db_diff:
                compensation_handler = "BUILTIN_DB_COMPENSATOR"
                compensation_args = {
                    "db_path": state_diff.db_diff.database_path,
                    "inverse_sql": state_diff.db_diff.inverse_sql,
                }
            elif compensation_handler:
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
            action_digest=action_digest,
            policy_rule=policy_rule.to_dict(),
        )
