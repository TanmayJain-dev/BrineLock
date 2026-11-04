"""
Agent-Sentinel: LangGraph / LangChain Adapter

Wraps standard LangChain tool definitions with Sentinel capability & dry-run gating.
"""

from __future__ import annotations
from typing import Any, Callable
from agent_sentinel.gateway.gateway import SentinelGateway
from agent_sentinel.core.capabilities import CapabilityToken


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
            # If arguments are passed as kwargs
            result = gateway.execute(token=token, tool_name=tool_name, arguments=kwargs)
            return result.output
        wrapper.__name__ = fn.__name__
        wrapper.__doc__ = fn.__doc__
        return wrapper
    return decorator
