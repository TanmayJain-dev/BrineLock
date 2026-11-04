"""
Agent-Sentinel: CrewAI Tool Guard Decorator

Enforces capability tokens and dry-run previews on CrewAI agent tools.
"""

from __future__ import annotations
from typing import Any, Callable
from agent_sentinel.gateway.gateway import SentinelGateway
from agent_sentinel.core.capabilities import CapabilityToken


class CrewAISentinelGuard:
    """
    Wraps CrewAI tool executions with Sentinel capability verification.
    """

    def __init__(self, gateway: SentinelGateway):
        self.gateway = gateway

    def guard_tool(self, tool_name: str, token_getter: Callable[[], CapabilityToken]):
        """
        Decorator for CrewAI tool methods.
        """
        def decorator(fn: Callable[..., Any]):
            def wrapper(*args, **kwargs):
                token = token_getter()
                # Check capability and execute
                res = self.gateway.execute(
                    token=token,
                    tool_name=tool_name,
                    arguments=kwargs,
                )
                return res.output
            wrapper.__name__ = fn.__name__
            wrapper.__doc__ = fn.__doc__
            return wrapper
        return decorator
