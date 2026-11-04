"""
Agent-Sentinel: Deterministic, Capability-Based Security & Virtual Dry-Run Middleware
for Autonomous AI Agents.
"""

from agent_sentinel.core.capabilities import (
    Caveat,
    CapabilityToken,
    CapabilityAuthority,
)
from agent_sentinel.core.envelope import (
    InertDataEnvelope,
    InjectionFinding,
)
from agent_sentinel.core.taxonomy import (
    ActionClass,
    ToolMetadata,
    ActionTaxonomyRegistry,
)
from agent_sentinel.core.exceptions import (
    SentinelError,
    CapabilitySecurityError,
    InvalidCapabilityTokenError,
    ExpiredCapabilityTokenError,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    HumanApprovalRequiredException,
    CompensationError,
    IrreversibleActionError,
)
from agent_sentinel.shadow.runner import ShadowRunner, StateDiff
from agent_sentinel.shadow.fs_shadow import FilesystemShadow, FsDiff
from agent_sentinel.shadow.db_shadow import DatabaseShadow, DbDiff
from agent_sentinel.shadow.api_shadow import ApiShadow, ApiDiff
from agent_sentinel.ledger.action_ledger import ActionLedger, LedgerEntry
from agent_sentinel.gateway.gateway import SentinelGateway, GatewayExecutionResult

__version__ = "0.1.0"

__all__ = [
    "Caveat",
    "CapabilityToken",
    "CapabilityAuthority",
    "InertDataEnvelope",
    "InjectionFinding",
    "ActionClass",
    "ToolMetadata",
    "ActionTaxonomyRegistry",
    "SentinelError",
    "CapabilitySecurityError",
    "InvalidCapabilityTokenError",
    "ExpiredCapabilityTokenError",
    "UnauthorizedToolError",
    "CapabilityCaveatViolationError",
    "HumanApprovalRequiredException",
    "CompensationError",
    "IrreversibleActionError",
    "ShadowRunner",
    "StateDiff",
    "FilesystemShadow",
    "FsDiff",
    "DatabaseShadow",
    "DbDiff",
    "ApiShadow",
    "ApiDiff",
    "ActionLedger",
    "LedgerEntry",
    "SentinelGateway",
    "GatewayExecutionResult",
]
