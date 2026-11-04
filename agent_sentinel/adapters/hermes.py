"""
Agent-Sentinel: Hermes & ReAct Loop Tool Adapter

Provides a seamless interceptor for standard LLM tool calling loops
(e.g., Nous Hermes, OpenAI tool calls, Anthropic tool use).
"""

from __future__ import annotations
from typing import Any, Optional
from agent_sentinel.gateway.gateway import SentinelGateway, GatewayExecutionResult
from agent_sentinel.core.capabilities import CapabilityToken


class SentinelToolDispatcher:
    """
    Drop-in tool dispatcher for LLM agent loops.
    Intercepts proposed tool invocations and executes them through SentinelGateway.
    """

    def __init__(self, gateway: SentinelGateway, active_token: CapabilityToken):
        self.gateway = gateway
        self.active_token = active_token

    def dispatch(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        hitl_approval_token: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Executes the tool call via Sentinel and returns a standardized response dict
        suitable for feeding back into the agent reasoning context.
        """
        try:
            res: GatewayExecutionResult = self.gateway.execute(
                token=self.active_token,
                tool_name=tool_name,
                arguments=arguments,
                hitl_approval_token=hitl_approval_token,
            )
            return {
                "status": "success",
                "result": res.output,
                "diff_summary": res.state_diff.diff_summary,
                "ledger_entry_id": res.ledger_entry.entry_id if res.ledger_entry else None,
            }
        except Exception as e:
            return {
                "status": "security_blocked",
                "error_type": type(e).__name__,
                "error_message": str(e),
                "is_sentinel_policy_violation": True,
            }
