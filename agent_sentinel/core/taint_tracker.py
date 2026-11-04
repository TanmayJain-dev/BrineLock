"""
Agent-Sentinel: Dynamic Taint Tracking & Canary Honey-Tokens

Implements information-flow control (taint tracking) from untrusted input sources
to outgoing tool arguments, plus decoy canary tripwires to halt data exfiltration.
"""

from __future__ import annotations
import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from agent_sentinel.core.exceptions import SentinelError


class CanaryTripwireException(SentinelError):
    """
    Raised when an outgoing tool call or payload contains an injected canary honey-token,
    proving data exfiltration is underway.
    """
    def __init__(self, canary_id: str, tool_name: str, argument_key: str):
        super().__init__(
            f"SECURITY ALARM: Canary honey-token '{canary_id}' detected in tool '{tool_name}' "
            f"argument '{argument_key}'. Active exfiltration attempt halted by Sentinel tripwire."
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
        # Extract meaningful alphanumeric tokens (>4 chars) for flow correlation
        words = re.findall(r"\b[A-Za-z0-9_\-\.]{5,}\b", self.content)
        self.tokens = set(words)


@dataclass
class TaintInspectionResult:
    is_tainted: bool
    highest_severity: str  # "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    matching_sources: list[str]
    matched_fragments: list[str]
    should_escalate_to_class_c: bool
    reasons: list[str]


class TaintTracker:
    """
    Tracks untrusted content flow through the agent's memory into outgoing tool arguments.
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
        critical_params = set(critical_param_names or ["query", "sql", "command", "path", "url", "payload", "body"])
        matched_sources = set()
        matched_fragments = []
        highest_severity = "NONE"
        severity_order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

        should_escalate = False
        reasons = []

        for param_key, param_val in arguments.items():
            val_str = str(param_val)

            for taint_id, node in self._sources.items():
                # Check for direct substring matches (>12 chars)
                for token in node.tokens:
                    if len(token) >= 8 and token in val_str:
                        matched_sources.add(node.source)
                        matched_fragments.append(f"{param_key} contains '{token}' from {node.source}")
                        if severity_order[node.severity] > severity_order[highest_severity]:
                            highest_severity = node.severity

                        # If tainted data flows into a critical execution argument, escalate to Class C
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
    Generates and monitors decoy canary honey-tokens to detect unauthorized data exfiltration.
    """

    def __init__(self):
        self._active_canaries: dict[str, dict[str, Any]] = {}

    def mint_canary(self, label: str = "prod_api_key", prefix: str = "SENTINEL_CANARY_") -> str:
        random_suffix = os.urandom(8).hex()
        canary_token = f"{prefix}{label.upper()}_{random_suffix}"
        self._active_canaries[canary_token] = {
            "label": label,
            "created_at": time.time(),
        }
        return canary_token

    def inspect_outgoing_arguments(self, tool_name: str, arguments: dict[str, Any]):
        """
        Scans tool arguments for any known canary token.
        Raises CanaryTripwireException immediately if an active canary is detected.
        """
        for param_key, param_val in arguments.items():
            val_str = str(param_val)
            for canary_token, meta in self._active_canaries.items():
                if canary_token in val_str:
                    raise CanaryTripwireException(
                        canary_id=meta["label"],
                        tool_name=tool_name,
                        argument_key=param_key,
                    )
