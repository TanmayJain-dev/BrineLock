"""
Agent-Sentinel: Core Exceptions
Deterministic security exceptions raised by the policy gate, shadow engine, and ledger.
"""

class SentinelError(Exception):
    """Base class for all Agent-Sentinel exceptions."""
    pass


class CapabilitySecurityError(SentinelError):
    """Base class for all capability authorization and verification failures."""
    pass


class InvalidCapabilityTokenError(CapabilitySecurityError):
    """Raised when a token signature is invalid, forged, or malformed."""
    pass


class ExpiredCapabilityTokenError(CapabilitySecurityError):
    """Raised when a capability token has exceeded its TTL (expires_at)."""
    pass


class UnauthorizedToolError(CapabilitySecurityError):
    """Raised when an agent attempts to invoke a tool outside its allowed scope."""
    def __init__(self, tool_name: str, allowed_tools: list[str]):
        super().__init__(
            f"Access Denied: Tool '{tool_name}' is not authorized. Allowed tools: {allowed_tools}"
        )
        self.tool_name = tool_name
        self.allowed_tools = allowed_tools


class CapabilityCaveatViolationError(CapabilitySecurityError):
    """Raised when tool arguments violate a token caveat constraint."""
    def __init__(self, caveat: str, details: str):
        super().__init__(f"Capability Caveat Violation: [{caveat}] -> {details}")
        self.caveat = caveat
        self.details = details


class MaxDelegationDepthExceededError(CapabilitySecurityError):
    """Raised when a delegated token exceeds permitted delegation depth."""
    pass


class ActionClassificationError(SentinelError):
    """Raised when action classification fails or is invalid."""
    pass


class HumanApprovalRequiredException(SentinelError):
    """
    Raised when a Class C / R3 (Strictly Irreversible) action is proposed
    and lacks the required cryptographically verified human approval token.
    """
    def __init__(self, tool_name: str, action_class: str, state_diff: dict, prompt: str):
        super().__init__(
            f"CLASS_C_IRREVERSIBLE / R3 Action Blocked ({action_class}): Tool '{tool_name}' requires explicit human clearance. "
            f"Diff: {state_diff}"
        )
        self.tool_name = tool_name
        self.action_class = action_class
        self.state_diff = state_diff
        self.prompt = prompt


class CompensationError(SentinelError):
    """Raised when an action rollback or Saga compensation handler fails."""
    pass


class IrreversibleActionError(CompensationError):
    """Raised when attempting to roll back a Class C / R3 irreversible action."""
    pass
