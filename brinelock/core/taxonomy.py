"""
Agent-Sentinel: Action Taxonomy & Reversibility Classification (R0–R3 Standard)

Formally categorizes autonomous agent actions into four risk tiers:
- R0: Read-only, zero side effects (SELECT, read_file, search). Runs under token.
- R1: Reversible via deterministic inverse patch or Saga (local file write, DB transaction).
- R2: Delayable commit with undo window (send_email, post_message, queue_webhook).
- R3: Strictly irreversible, cannot be undone (wire transfers, public tweet, DROP TABLE).
"""

from __future__ import annotations
from enum import Enum
from dataclasses import dataclass
from typing import Optional, Any


class ActionClass(str, Enum):
    # R0-R3 Standard (Technical Blueprint v1.0)
    R0_READ_ONLY = "R0"
    R1_REVERSIBLE = "R1"
    R2_DELAYABLE_HOLD = "R2"
    R3_IRREVERSIBLE = "R3"

    # Backward compatibility aliases
    CLASS_A_REVERSIBLE = "R1"
    CLASS_B_COMPENSATABLE = "R1"
    CLASS_C_IRREVERSIBLE = "R3"


@dataclass
class ToolMetadata:
    """
    Metadata associated with a tool in the Sentinel registry.
    """
    tool_name: str
    action_class: ActionClass
    description: str
    shadow_type: str = "none"  # "filesystem", "database", "api", or "none"
    compensation_handler: Optional[str] = None  # tool name or handler id for R1 inverse
    requires_hitl: bool = False  # automatically True for R3
    undo_window_seconds: float = 10.0  # For R2 hold queue delay

    def __post_init__(self):
        # Treat R3 or CLASS_C as requiring human approval
        if self.action_class in (ActionClass.R3_IRREVERSIBLE, ActionClass.CLASS_C_IRREVERSIBLE):
            self.requires_hitl = True


class ActionTaxonomyRegistry:
    """
    Registry for tool metadata and risk classification rules.
    """

    def __init__(self):
        self._registry: dict[str, ToolMetadata] = {}

    def register(
        self,
        tool_name: str,
        action_class: ActionClass,
        description: str = "",
        shadow_type: str = "none",
        compensation_handler: Optional[str] = None,
        undo_window_seconds: float = 10.0,
    ) -> ToolMetadata:
        meta = ToolMetadata(
            tool_name=tool_name,
            action_class=action_class,
            description=description,
            shadow_type=shadow_type,
            compensation_handler=compensation_handler,
            undo_window_seconds=undo_window_seconds,
        )
        self._registry[tool_name] = meta
        return meta

    def get(self, tool_name: str) -> Optional[ToolMetadata]:
        return self._registry.get(tool_name)

    def classify_or_default(self, tool_name: str) -> ToolMetadata:
        """
        Returns registered metadata or defaults to highest caution (R3 Irreversible)
        if an unknown tool is invoked.
        """
        if tool_name in self._registry:
            return self._registry[tool_name]
        return ToolMetadata(
            tool_name=tool_name,
            action_class=ActionClass.R3_IRREVERSIBLE,
            description="Unclassified tool (defaulted to R3 Irreversible for safety)",
            shadow_type="none",
            requires_hitl=True,
        )
