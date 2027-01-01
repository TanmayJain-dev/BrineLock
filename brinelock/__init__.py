"""
BrineLock: Cryptographic Capability Envelope & Deterministic Rollback Gateway
for Autonomous AI Agents.
"""

from brinelock.core.capabilities import (
    Caveat,
    CapabilityToken,
    CapabilityAuthority,
)
from brinelock.core.asymmetric_tokens import (
    AsymmetricCapabilityToken,
    AsymmetricCapabilityAuthority,
)
from brinelock.core.envelope import (
    InertDataEnvelope,
    InjectionFinding,
)
from brinelock.core.taint_tracker import (
    TaintTracker,
    TaintNode,
    TaintInspectionResult,
    CanaryManager,
    CanaryTripwireException,
)
from brinelock.core.secret_shield import (
    SecretShield,
    SecretShieldViolationError,
    RegisteredSecret,
)
from brinelock.core.taxonomy import (
    ActionClass,
    ToolMetadata,
    ActionTaxonomyRegistry,
)
from brinelock.core.exceptions import (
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
from brinelock.shadow.runner import ShadowRunner, StateDiff
from brinelock.shadow.fs_shadow import FilesystemShadow, FsDiff
from brinelock.shadow.cow_fs import CowFilesystem, CowDiffSummary
from brinelock.shadow.db_shadow import DatabaseShadow, DbDiff
from brinelock.shadow.sql_proxy import SqlProxySandbox, SqlProxyDiff
from brinelock.shadow.api_shadow import ApiShadow, ApiDiff
from brinelock.shadow.network_guard import NetworkGuard, EgressDomainBlockedError
from brinelock.ledger.action_ledger import ActionLedger, LedgerEntry, LedgerEntryStatus
from brinelock.ledger.sparse_merkle_tree import SparseMerkleTree, MerkleProof
from brinelock.ledger.wal_ledger import WalActionLedger, WalEntry, SagaStatus
from brinelock.ledger.worm_exporter import WormComplianceExporter, ComplianceCheckpoint
from brinelock.ledger.hold_queue import HoldQueue, HoldItem, HoldStatus
from brinelock.gateway.gateway import SentinelGateway, GatewayExecutionResult, compute_action_digest
from brinelock.mcp.server import SentinelMcpServer
from brinelock.ui.approval_console import ApprovalConsoleManager, ApprovalStatus
from brinelock.vibe import guard, protect, undo, cancel_held, VibeSession
from brinelock.client import RemoteSentinelClient, RemoteBrineLockClient, remote_guard

# Aliases for brand evolution & 100% backwards compatibility
BrineLockGateway = SentinelGateway
BrineLockMcpServer = SentinelMcpServer
BrineLockAuthority = CapabilityAuthority
SentinelAuthority = CapabilityAuthority
BrineLockError = SentinelError

try:
    from brinelock.web.auth import AuthStore, UserAccount
except ImportError:
    AuthStore = None  # type: ignore
    UserAccount = None  # type: ignore

from brinelock.core.unicode_sanitizer import UnicodeSanitizer, SanitizationResult
from brinelock.core.mcp_pinning import (
    McpManifestPinner,
    McpPinningError,
    McpToolPoisoningError,
    McpRugPullError,
    McpToolShadowingError,
    McpLockfileTamperedError,
)
from brinelock.core.circuit_breaker import (
    AgentCircuitBreaker,
    BreakerPolicy,
    CircuitBreakerTrippedError,
)
from brinelock.shadow.egress_executor import (
    PinnedEgressExecutor,
    PinnedHttpResponse,
    DnsRebindingBlockedError,
    RedirectBlockedError,
    ResponseTooLargeError,
)
from brinelock.shadow.neon_branch_guard import (
    NeonBranchGuard,
    SqlShadowDiff,
    DestructiveSqlBlockedError,
)
from brinelock.ledger.compliance_bundle import ComplianceBundleExporter, AuditRecord
from brinelock.sdk import BrineLock, BrineLockBlockedError

__version__ = "1.7.0"

__all__ = [
    "guard",
    "protect",
    "undo",
    "cancel_held",
    "remote_guard",
    "RemoteBrineLockClient",
    "RemoteSentinelClient",
    "BrineLockGateway",
    "SentinelGateway",
    "BrineLockMcpServer",
    "SentinelMcpServer",
    "BrineLockAuthority",
    "SentinelAuthority",
    "BrineLockError",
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
    "LedgerEntryStatus",
    "SparseMerkleTree",
    "MerkleProof",
    "WalActionLedger",
    "WalEntry",
    "SagaStatus",
    "WormComplianceExporter",
    "ComplianceCheckpoint",
    "HoldQueue",
    "HoldItem",
    "HoldStatus",
    "compute_action_digest",
    "GatewayExecutionResult",
    "ApprovalConsoleManager",
    "ApprovalStatus",
]
