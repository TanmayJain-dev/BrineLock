"""
Agent-Sentinel: Action Taxonomy & Classification Layer

Formally categorizes autonomous agent actions into three risk tiers:
- Class A: Deterministically Reversible (local file write, Git commit, local DB transaction)
- Class B: Semantically Compensatable (Sagas: book -> cancel, create draft -> delete draft)
- Class C: Strictly Irreversible (live email, SMS, financial charge, external delete, shell exec)
"""

from __future__ import annotations
from enum import Enum
from dataclasses import dataclass
from typing import Optional, Callable, Any


class ActionClass(str, Enum):
    CLASS_A_REVERSIBLE = "CLASS_A_REVERSIBLE"
    CLASS_B_COMPENSATABLE = "CLASS_B_COMPENSATABLE"
    CLASS_C_IRREVERSIBLE = "CLASS_C_IRREVERSIBLE"


@dataclass
class ToolMetadata:
    """
    Metadata associated with a tool in the Sentinel registry.
    """
    tool_name: str
    action_class: ActionClass
    description: str
    shadow_type: str = "none"  # "filesystem", "database", "api", or "none"
    compensation_handler: Optional[str] = None  # tool name or handler id for Class B inverse
    requires_hitl: bool = False  # automatically True for Class C

    def __post_init__(self):
        if self.action_class == ActionClass.CLASS_C_IRREVERSIBLE:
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
    ) -> ToolMetadata:
        meta = ToolMetadata(
            tool_name=tool_name,
            action_class=action_class,
            description=description,
            shadow_type=shadow_type,
            compensation_handler=compensation_handler,
        )
        self._registry[tool_name] = meta
        return meta

    def get(self, tool_name: str) -> Optional[ToolMetadata]:
        return self._registry.get(tool_name)

    def classify_or_default(self, tool_name: str) -> ToolMetadata:
        """
        Returns registered metadata or defaults to highest caution (Class C Irreversible)
        if an unknown tool is registered.
        """
        if tool_name in self._registry:
            return self._registry[tool_name]
        return ToolMetadata(
            tool_name=tool_name,
            action_class=ActionClass.CLASS_C_IRREVERSIBLE,
            description="Unclassified tool (defaulted to Class C for safety)",
            shadow_type="none",
            requires_hitl=True,
        )
