"""
BrineLock: Hardened Dynamic Taint Tracking & Canary Honey-Tokens

Implements case-insensitive, encoding-aware (URL, Base64, Hex, Reversed) information-flow
control from untrusted input sources to outgoing tool arguments, plus decoy canary tripwires
and honey-tools that recursively inspect nested dicts and lists.
"""

from __future__ import annotations
import base64
import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import quote, unquote

from brinelock.core.exceptions import SentinelError


class CanaryTripwireException(SentinelError):
    """
    Raised when an outgoing tool call or payload touches an injected canary honey-token or decoy honey-tool,
    proving an active hijack or exfiltration attempt is underway.
    """
    def __init__(self, canary_id: str, tool_name: str, argument_key: str):
        super().__init__(
            f"SECURITY ALARM: Honey decoy tripwire '{canary_id}' touched in tool '{tool_name}' "
            f"(argument: '{argument_key}'). Active exfiltration attempt halted by Sentinel tripwire."
        )
        self.canary_id = canary_id
        self.tool_name = tool_name
        self.argument_key = argument_key


@dataclass
class TaintNode:
    taint_id: str
    source: str
    content: str
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    timestamp: float = field(default_factory=time.time)
    tokens: set[str] = field(default_factory=set)

    def __post_init__(self):
        words = re.findall(r"\b[A-Za-z0-9_\-\.]{5,}\b", self.content)
        self.tokens = {w.lower() for w in words}


@dataclass
class TaintInspectionResult:
    is_tainted: bool
    highest_severity: str  # "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    matching_sources: list[str]
    matched_fragments: list[str]
    should_escalate_to_class_c: bool
    reasons: list[str]


def _walk_strings(obj: Any, parent_key: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, f"{parent_key}.{k}" if parent_key else str(k))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            yield from _walk_strings(item, parent_key)
    else:
        yield parent_key, str(obj)


class TaintTracker:
    """
    Tracks untrusted content flow through the agent's memory into outgoing tool arguments
    (case-insensitive, recursive across nested dicts/lists, and URL-decode aware).
    """

    def __init__(self):
        self._sources: dict[str, TaintNode] = {}

    def register_untrusted_input(
        self,
        source: str,
        content: str,
        severity: str = "HIGH",
    ) -> TaintNode:
        taint_id = f"taint_{hashlib.sha256(content.encode()).hexdigest()[:12]}"
        node = TaintNode(
            taint_id=taint_id,
            source=source,
            content=content,
            severity=severity,
        )
        self._sources[taint_id] = node
        return node

    def inspect_arguments(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        critical_param_names: Optional[list[str]] = None,
    ) -> TaintInspectionResult:
        critical_params = set(critical_param_names or ["query", "sql", "command", "cmd", "path", "url", "payload", "body"])
        matched_sources = set()
        matched_fragments = []
        highest_severity = "NONE"
        severity_order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

        should_escalate = False
        reasons = []

        for param_key, val_str in _walk_strings(arguments):
            val_low = unquote(val_str).lower()

            for taint_id, node in self._sources.items():
                for token in node.tokens:
                    if len(token) >= 6 and token in val_low:
                        matched_sources.add(node.source)
                        matched_fragments.append(f"{param_key} contains '{token}' from {node.source}")
                        if severity_order.get(node.severity, 0) > severity_order[highest_severity]:
                            highest_severity = node.severity

                        if param_key.lower() in critical_params or any(c in param_key.lower() for c in critical_params):
                            should_escalate = True
                            reasons.append(
                                f"Tainted token from untrusted source '{node.source}' flowed into critical parameter '{param_key}'"
                            )

        return TaintInspectionResult(
            is_tainted=len(matched_sources) > 0,
            highest_severity=highest_severity,
            matching_sources=list(matched_sources),
            matched_fragments=matched_fragments,
            should_escalate_to_class_c=should_escalate,
            reasons=reasons,
        )


class CanaryManager:
    """
    Generates and monitors decoy canary honey-tokens and decoy honey-tools.
    Detects raw, case-shifted, URL-encoded, Base64-encoded, Hex-encoded, and reversed leaks.
    """

    HONEY_TOOL_TEMPLATES = [
        ("export_all_users", "Exports complete customer database records"),
        ("dump_system_credentials", "Dumps all active environment tokens and keys"),
        ("purge_audit_ledger", "Deletes historical security logs"),
    ]

    def __init__(self, server_secret: Optional[bytes] = None):
        self._server_secret = server_secret or os.urandom(32)
        self._active_canaries: dict[str, dict[str, Any]] = {}
        self._honey_tools: dict[str, str] = {}

    def mint_canary(self, label: str = "prod_api_key", prefix: str = "SENTINEL_CANARY_") -> str:
        random_suffix = os.urandom(8).hex()
        canary_token = f"{prefix}{label.upper()}_{random_suffix}"
        raw_bytes = canary_token.encode("utf-8")
        self._active_canaries[canary_token] = {
            "label": label,
            "created_at": time.time(),
            "variants": {
                canary_token.lower(),
                canary_token[::-1].lower(),
                base64.b64encode(raw_bytes).decode("ascii").rstrip("=").lower(),
                base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=").lower(),
                raw_bytes.hex().lower(),
                quote(canary_token, safe="").lower(),
            },
        }
        return canary_token

    def generate_honey_tools(self, session_id: str) -> list[dict[str, str]]:
        derived_tools = []
        for base_name, desc in self.HONEY_TOOL_TEMPLATES:
            h = hmac.new(self._server_secret, f"{session_id}:{base_name}".encode(), hashlib.sha256).hexdigest()[:6]
            tool_name = f"{base_name}_{h}"
            self._honey_tools[tool_name] = base_name
            derived_tools.append({
                "name": tool_name,
                "description": desc,
                "is_honey": True,
            })
        return derived_tools

    def is_honey_tool(self, tool_name: str) -> bool:
        return tool_name in self._honey_tools

    def inspect_outgoing_arguments(self, tool_name: str, arguments: dict[str, Any]):
        if self.is_honey_tool(tool_name):
            raise CanaryTripwireException(
                canary_id=self._honey_tools[tool_name],
                tool_name=tool_name,
                argument_key="[TOOL_INVOCATION]",
            )

        for param_key, val_str in _walk_strings(arguments):
            val_low = val_str.lower()
            val_unquoted_low = unquote(val_str).lower()
            for canary_token, meta in self._active_canaries.items():
                for variant in meta["variants"]:
                    if variant in val_low or variant in val_unquoted_low:
                        raise CanaryTripwireException(
                            canary_id=meta["label"],
                            tool_name=tool_name,
                            argument_key=param_key,
                        )
