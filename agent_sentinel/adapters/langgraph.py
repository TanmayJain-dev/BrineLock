"""
Agent-Sentinel: LangGraph StateGraph Middleware Node

Seamlessly integrates with LangGraph workflows.
Intercepts tool executions, enforces capability tokens from state,
generates state diffs, and creates clean Human-In-The-Loop interrupts on Class C actions.
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Callable, Optional

from agent_sentinel.gateway.gateway import SentinelGateway
from agent_sentinel.core.capabilities import CapabilityToken
from agent_sentinel.core.exceptions import (
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    HumanApprovalRequiredException,
)


@dataclass
class LangGraphHitlInterrupt:
    """
    State payload emitted when a Class C action requires human intervention.
    """
    tool_name: str
    arguments: dict[str, Any]
    state_diff: dict[str, Any]
    prompt: str


def sentinel_tool(
    gateway: SentinelGateway,
    token_getter: Callable[[], CapabilityToken],
    tool_name: str,
):
    """
    Decorator for wrapping standalone tool functions with Sentinel protection.
    """
    def decorator(fn: Callable[..., Any]):
        def wrapper(*args, **kwargs):
            token = token_getter()
            result = gateway.execute(token=token, tool_name=tool_name, arguments=kwargs)
            return result.output
        wrapper.__name__ = fn.__name__
        wrapper.__doc__ = fn.__doc__
        return wrapper
    return decorator


class LangGraphSentinelNode:
    """
    A LangGraph node that intercepts and executes tool calls with Sentinel protection.
    """

    def __init__(self, gateway: SentinelGateway, token_key: str = "capability_token"):
        self.gateway = gateway
        self.token_key = token_key

    def __call__(self, state: dict[str, Any]) -> dict[str, Any]:
        token: Optional[CapabilityToken] = state.get(self.token_key)
        if not token:
            return {
                **state,
                "error": "Sentinel Policy Blocked: No capability_token present in LangGraph state",
                "tool_results": [{"status": "blocked", "error": "Missing capability_token"}],
            }

        proposed_calls = state.get("proposed_tool_calls", [])
        tool_results = []
        hitl_interrupt = None

        for call in proposed_calls:
            tool_name = call.get("name")
            arguments = call.get("arguments", {})
            hitl_approval_token = state.get("hitl_approval_token")

            try:
                res = self.gateway.execute(
                    token=token,
                    tool_name=tool_name,
                    arguments=arguments,
                    hitl_approval_token=hitl_approval_token,
                )
                tool_results.append({
                    "status": "success",
                    "tool_name": tool_name,
                    "output": res.output,
                    "diff_summary": res.state_diff.diff_summary,
                    "ledger_entry_id": res.ledger_entry.entry_id if res.ledger_entry else None,
                })
            except HumanApprovalRequiredException as e:
                hitl_interrupt = LangGraphHitlInterrupt(
                    tool_name=e.tool_name,
                    arguments=arguments,
                    state_diff=e.state_diff,
                    prompt=e.prompt,
                )
                tool_results.append({
                    "status": "hitl_interrupted",
                    "tool_name": tool_name,
                    "requires_clearance": True,
                    "prompt": e.prompt,
                })
                break
            except (UnauthorizedToolError, CapabilityCaveatViolationError) as e:
                tool_results.append({
                    "status": "security_blocked",
                    "tool_name": tool_name,
                    "error_type": type(e).__name__,
                    "error_message": str(e),
                })
            except Exception as e:
                tool_results.append({
                    "status": "execution_failed",
                    "tool_name": tool_name,
                    "error": str(e),
                })

        updated_state = {
            **state,
            "tool_results": tool_results,
            "hitl_interrupted": hitl_interrupt is not None,
            "hitl_payload": hitl_interrupt.__dict__ if hitl_interrupt else None,
        }
        return updated_state
