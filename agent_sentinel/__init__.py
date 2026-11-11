"""
Agent-Sentinel: Deterministic, Capability-Based Security & Virtual Dry-Run Middleware
for Autonomous AI Agents.
"""

from agent_sentinel.core.capabilities import (
    Caveat,
    CapabilityToken,
    CapabilityAuthority,
)
from agent_sentinel.core.asymmetric_tokens import (
    AsymmetricCapabilityToken,
    AsymmetricCapabilityAuthority,
)
from agent_sentinel.core.envelope import (
    InertDataEnvelope,
    InjectionFinding,
)
from agent_sentinel.core.taint_tracker import (
    TaintTracker,
    TaintNode,
    TaintInspectionResult,
    CanaryManager,
    CanaryTripwireException,
)
from agent_sentinel.core.secret_shield import (
    SecretShield,
    SecretShieldViolationError,
    RegisteredSecret,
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
    MaxDelegationDepthExceededError,
    HumanApprovalRequiredException,
    CompensationError,
    IrreversibleActionError,
)
from agent_sentinel.shadow.runner import ShadowRunner, StateDiff
from agent_sentinel.shadow.fs_shadow import FilesystemShadow, FsDiff
from agent_sentinel.shadow.cow_fs import CowFilesystem, CowDiffSummary
from agent_sentinel.shadow.db_shadow import DatabaseShadow, DbDiff
from agent_sentinel.shadow.sql_proxy import SqlProxySandbox, SqlProxyDiff
from agent_sentinel.shadow.api_shadow import ApiShadow, ApiDiff
from agent_sentinel.shadow.network_guard import NetworkGuard, EgressDomainBlockedError
from agent_sentinel.ledger.action_ledger import ActionLedger, LedgerEntry
from agent_sentinel.ledger.sparse_merkle_tree import SparseMerkleTree, MerkleProof
from agent_sentinel.ledger.wal_ledger import WalActionLedger, WalEntry, SagaStatus
from agent_sentinel.ledger.worm_exporter import WormComplianceExporter, ComplianceCheckpoint
from agent_sentinel.ledger.hold_queue import HoldQueue, HoldItem
from agent_sentinel.gateway.gateway import SentinelGateway, GatewayExecutionResult, compute_action_digest
from agent_sentinel.mcp.server import SentinelMcpServer
from agent_sentinel.ui.approval_console import ApprovalConsoleManager
from agent_sentinel.vibe import guard, protect, undo, cancel_held, VibeSession
from agent_sentinel.client import RemoteSentinelClient, remote_guard
try:
    from agent_sentinel.web.auth import AuthStore, UserAccount
except ImportError:
    AuthStore = None  # type: ignore
    UserAccount = None  # type: ignore

__version__ = "1.3.0"

__all__ = [
    "guard",
    "protect",
    "undo",
    "cancel_held",
    "remote_guard",
    "RemoteSentinelClient",
    "VibeSession",
    "AuthStore",
    "UserAccount",
    "SecretShield",
    "SecretShieldViolationError",
    "RegisteredSecret",
    "NetworkGuard",
    "EgressDomainBlockedError",
    "Caveat",
    "CapabilityToken",
    "CapabilityAuthority",
    "AsymmetricCapabilityToken",
    "AsymmetricCapabilityAuthority",
    "InertDataEnvelope",
    "InjectionFinding",
    "TaintTracker",
    "TaintNode",
    "TaintInspectionResult",
    "CanaryManager",
    "CanaryTripwireException",
    "ActionClass",
    "ToolMetadata",
    "ActionTaxonomyRegistry",
    "SentinelError",
    "CapabilitySecurityError",
    "InvalidCapabilityTokenError",
    "ExpiredCapabilityTokenError",
    "UnauthorizedToolError",
    "CapabilityCaveatViolationError",
    "MaxDelegationDepthExceededError",
    "HumanApprovalRequiredException",
    "CompensationError",
    "IrreversibleActionError",
    "ShadowRunner",
    "StateDiff",
    "FilesystemShadow",
    "FsDiff",
    "CowFilesystem",
    "CowDiffSummary",
    "DatabaseShadow",
    "DbDiff",
    "SqlProxySandbox",
    "SqlProxyDiff",
    "ApiShadow",
    "ApiDiff",
    "ActionLedger",
    "LedgerEntry",
    "SparseMerkleTree",
    "MerkleProof",
    "WalActionLedger",
    "WalEntry",
    "SagaStatus",
    "WormComplianceExporter",
    "ComplianceCheckpoint",
    "HoldQueue",
    "HoldItem",
    "compute_action_digest",
    "SentinelGateway",
    "GatewayExecutionResult",
    "SentinelMcpServer",
    "ApprovalConsoleManager",
]
