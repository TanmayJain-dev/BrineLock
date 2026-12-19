"""
BrineLock: Dynamic Tool Guardrails & User/Organization Policy Studio

Tools are NOT hardcoded: whenever any agent invokes a tool for the first time,
BrineLock's AI Classifier analyzes it, records it into the user's guardrail set,
and lets the user customize its enforcement mode immediately.
"""

from __future__ import annotations
import time
from enum import Enum
from dataclasses import dataclass, field
from typing import Any, Optional


class EnforcementMode(str, Enum):
    AUTO_PERMIT = "AUTO_PERMIT"          # R0 / R1: Execute immediately with dry-run & snapshot
    HOLD_QUEUE = "HOLD_QUEUE"            # R2: Hold for configurable undo window before executing
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"# R3: Pause agent and require human/mobile approval
    STRICTLY_BLOCKED = "STRICTLY_BLOCKED"# Unconditionally blocked outside the model


@dataclass
class ToolPolicyRule:
    tool_name: str
    mode: EnforcementMode
    category: str = "Discovered"
    description: str = ""
    reasons: str = ""
    undo_window_seconds: float = 10.0
    discovered_by: str = "auto"  # "auto" or "manual"
    classified_by: str = "semantic_analyzer"
    call_count: int = 0
    last_seen: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "mode": self.mode.value,
            "category": self.category,
            "description": self.description,
            "reasons": self.reasons,
            "undo_window_seconds": self.undo_window_seconds,
            "discovered_by": self.discovered_by,
            "classified_by": self.classified_by,
            "call_count": self.call_count,
            "last_seen": self.last_seen,
        }


@dataclass
class PolicyProfile:
    profile_id: str
    name: str
    profile_type: str = "user"  # "user" or "organization"
    organization_name: str = ""
    tagline: str = ""
    jurisdiction: str = ""
    allowed_workspace: str = "./"
    egress_domains: list[str] = field(default_factory=list)
    rules: dict[str, ToolPolicyRule] = field(default_factory=dict)
    chain_of_custody_enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "name": self.name,
            "profile_type": self.profile_type,
            "organization_name": self.organization_name,
            "tagline": self.tagline,
            "jurisdiction": self.jurisdiction,
            "allowed_workspace": self.allowed_workspace,
            "egress_domains": self.egress_domains,
            "chain_of_custody_enabled": self.chain_of_custody_enabled,
            "rules": {k: v.to_dict() for k, v in self.rules.items()},
        }


class PolicyStudio:
    """
    Dynamic User & Organization Guardrail Management Engine with AI Auto-Discovery.
    """

    def __init__(self, default_profile_id: str = "personal_default"):
        self._profiles: dict[str, PolicyProfile] = {}
        self._build_default_profiles()
        self.active_profile_id = default_profile_id if default_profile_id in self._profiles else "personal_default"

    def _build_default_profiles(self):
        # Start with clean, non-hardcoded toolsets; tools are auto-discovered as agents call them
        self._profiles["personal_default"] = PolicyProfile(
            profile_id="personal_default",
            name="Personal Account",
            profile_type="user",
            organization_name="",
            tagline="AI-classified tool guardrails discovered from your agents",
            jurisdiction="User Account",
            allowed_workspace="./",
            egress_domains=[],
            rules={},
            chain_of_custody_enabled=True,
        )

        self._profiles["org_default"] = PolicyProfile(
            profile_id="org_default",
            name="Organization Workspace",
            profile_type="organization",
            organization_name="",
            tagline="Shared organization guardrails, audit logging, and mobile approval gates",
            jurisdiction="Organization",
            allowed_workspace="./",
            egress_domains=[],
            rules={},
            chain_of_custody_enabled=True,
        )

    @property
    def active_profile(self) -> PolicyProfile:
        return self._profiles[self.active_profile_id]

    def list_profiles(self) -> list[dict[str, Any]]:
        return [
            {
                "profile_id": p.profile_id,
                "name": p.name,
                "profile_type": p.profile_type,
                "organization_name": p.organization_name,
                "tagline": p.tagline,
                "jurisdiction": p.jurisdiction,
                "rule_count": len(p.rules),
                "is_active": p.profile_id == self.active_profile_id,
            }
            for p in self._profiles.values()
        ]

    def create_profile(
        self,
        profile_id: str,
        name: str,
        profile_type: str = "organization",
        organization_name: str = "",
        tagline: str = "",
        jurisdiction: str = "",
        allowed_workspace: str = "./",
        egress_domains: Optional[list[str]] = None,
        chain_of_custody_enabled: bool = True,
        clone_from: Optional[str] = None,
    ) -> PolicyProfile:
        clean_id = profile_id.strip().lower().replace(" ", "_")
        if not clean_id:
            raise ValueError("profile_id cannot be empty")
        if clean_id in self._profiles:
            raise ValueError(f"Profile '{clean_id}' already exists")

        rules: dict[str, ToolPolicyRule] = {}
        if clone_from and clone_from in self._profiles:
            for k, r in self._profiles[clone_from].rules.items():
                rules[k] = ToolPolicyRule(
                    tool_name=r.tool_name,
                    mode=r.mode,
                    category=r.category,
                    description=r.description,
                    reasons=r.reasons,
                    undo_window_seconds=r.undo_window_seconds,
                    discovered_by=r.discovered_by,
                    classified_by=r.classified_by,
                )

        profile = PolicyProfile(
            profile_id=clean_id,
            name=name.strip() or clean_id,
            profile_type=profile_type if profile_type in ("user", "organization") else "organization",
            organization_name=organization_name.strip() or name.strip(),
            tagline=tagline.strip() or "Custom workspace guardrail policy",
            jurisdiction=jurisdiction.strip() or "Custom Policy",
            allowed_workspace=allowed_workspace or "./",
            egress_domains=egress_domains or [],
            rules=rules,
            chain_of_custody_enabled=chain_of_custody_enabled,
        )
        self._profiles[clean_id] = profile
        self.active_profile_id = clean_id
        return profile

    def switch_profile(self, profile_id: str) -> PolicyProfile:
        if profile_id not in self._profiles:
            raise KeyError(f"Unknown policy profile '{profile_id}'")
        self.active_profile_id = profile_id
        return self._profiles[profile_id]

    def delete_profile(self, profile_id: str) -> bool:
        if profile_id not in self._profiles:
            raise KeyError(f"Unknown policy profile '{profile_id}'")
        if len(self._profiles) <= 1:
            raise ValueError("Cannot delete the last remaining policy profile")
        del self._profiles[profile_id]
        if self.active_profile_id == profile_id:
            self.active_profile_id = next(iter(self._profiles.keys()))
        return True

    def update_rule(
        self,
        tool_name: str,
        mode: EnforcementMode,
        profile_id: Optional[str] = None,
        category: Optional[str] = None,
        description: Optional[str] = None,
        reasons: Optional[str] = None,
        undo_window_seconds: Optional[float] = None,
    ) -> ToolPolicyRule:
        target_id = profile_id or self.active_profile_id
        if target_id not in self._profiles:
            raise KeyError(f"Unknown policy profile '{target_id}'")
        profile = self._profiles[target_id]

        if tool_name in profile.rules:
            rule = profile.rules[tool_name]
            rule.mode = mode
            if category is not None:
                rule.category = category
            if description is not None:
                rule.description = description
            if reasons is not None:
                rule.reasons = reasons
            if undo_window_seconds is not None:
                rule.undo_window_seconds = undo_window_seconds
            rule.discovered_by = "manual"
            return rule

        new_rule = ToolPolicyRule(
            tool_name=tool_name,
            mode=mode,
            category=category or "Custom",
            description=description or f"Operator rule for {tool_name}",
            reasons=reasons or f"Configured by operator to {mode.value}",
            undo_window_seconds=undo_window_seconds if undo_window_seconds is not None else 10.0,
            discovered_by="manual",
            classified_by="manual",
        )
        profile.rules[tool_name] = new_rule
        return new_rule

    def delete_rule(self, tool_name: str, profile_id: Optional[str] = None) -> bool:
        target_id = profile_id or self.active_profile_id
        if target_id not in self._profiles:
            raise KeyError(f"Unknown policy profile '{target_id}'")
        profile = self._profiles[target_id]
        if tool_name not in profile.rules:
            raise KeyError(f"Rule for tool '{tool_name}' not found in profile '{target_id}'")
        del profile.rules[tool_name]
        return True

    def evaluate_tool(
        self,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        auto_register: bool = True,
    ) -> ToolPolicyRule:
        profile = self.active_profile
        if tool_name in profile.rules:
            rule = profile.rules[tool_name]
            rule.call_count += 1
            rule.last_seen = time.time()
            return rule

        from brinelock.core.ai_classifier import AIToolClassifier
        classifier = AIToolClassifier()
        classification = classifier.classify_tool(tool_name, arguments=arguments)

        new_rule = ToolPolicyRule(
            tool_name=tool_name,
            mode=classification.recommended_mode,
            category=classification.category,
            description=f"Auto-discovered ({classification.risk_tier})",
            reasons=classification.rationale,
            discovered_by="auto",
            classified_by=classification.classified_by,
            call_count=1,
            last_seen=time.time(),
        )
        if auto_register:
            profile.rules[tool_name] = new_rule
        return new_rule

    def export_config(self) -> dict[str, Any]:
        return {
            "active_profile_id": self.active_profile_id,
            "profiles": {pid: prof.to_dict() for pid, prof in self._profiles.items()},
        }

    def load_config(self, cfg: Optional[dict[str, Any]]) -> None:
        if not isinstance(cfg, dict):
            return
        raw_profiles = cfg.get("profiles")
        if isinstance(raw_profiles, dict) and raw_profiles:
            loaded: dict[str, PolicyProfile] = {}
            for pid, pdata in raw_profiles.items():
                if not isinstance(pdata, dict):
                    continue
                rules: dict[str, ToolPolicyRule] = {}
                for tname, rdata in (pdata.get("rules") or {}).items():
                    if not isinstance(rdata, dict):
                        continue
                    try:
                        mode_enum = EnforcementMode(rdata.get("mode", EnforcementMode.REQUIRE_APPROVAL.value))
                    except ValueError:
                        mode_enum = EnforcementMode.REQUIRE_APPROVAL
                    rules[tname] = ToolPolicyRule(
                        tool_name=rdata.get("tool_name", tname),
                        mode=mode_enum,
                        category=rdata.get("category", "Discovered"),
                        description=rdata.get("description", ""),
                        reasons=rdata.get("reasons", ""),
                        undo_window_seconds=float(rdata.get("undo_window_seconds", 10.0)),
                        discovered_by=rdata.get("discovered_by", "auto"),
                        classified_by=rdata.get("classified_by", "semantic_analyzer"),
                        call_count=int(rdata.get("call_count", 0)),
                        last_seen=float(rdata.get("last_seen", time.time())),
                    )
                loaded[pid] = PolicyProfile(
                    profile_id=pdata.get("profile_id", pid),
                    name=pdata.get("name", pid),
                    profile_type=pdata.get("profile_type", "user"),
                    organization_name=pdata.get("organization_name", ""),
                    tagline=pdata.get("tagline", ""),
                    jurisdiction=pdata.get("jurisdiction", ""),
                    allowed_workspace=pdata.get("allowed_workspace", "./"),
                    egress_domains=list(pdata.get("egress_domains") or []),
                    rules=rules,
                    chain_of_custody_enabled=bool(pdata.get("chain_of_custody_enabled", True)),
                )
            if loaded:
                self._profiles = loaded
        active_id = cfg.get("active_profile_id")
        if active_id and active_id in self._profiles:
            self.active_profile_id = active_id
        elif self.active_profile_id not in self._profiles:
            self.active_profile_id = next(iter(self._profiles.keys()))

    def generate_agent_manifest(self, gateway_url: str = "") -> dict[str, Any]:
        profile = self.active_profile
        permitted, restricted, held, forbidden = [], [], [], []

        for rule in profile.rules.values():
            if rule.mode == EnforcementMode.AUTO_PERMIT:
                permitted.append(f"- {rule.tool_name}: {rule.description or rule.reasons}")
            elif rule.mode == EnforcementMode.HOLD_QUEUE:
                held.append(f"- {rule.tool_name}: {rule.description or rule.reasons} ({rule.undo_window_seconds}s hold)")
            elif rule.mode == EnforcementMode.REQUIRE_APPROVAL:
                restricted.append(f"- {rule.tool_name}: {rule.reasons}")
            elif rule.mode == EnforcementMode.STRICTLY_BLOCKED:
                forbidden.append(f"- {rule.tool_name}: {rule.reasons}")

        prompt_block = (
            f"=== BRINELOCK AGENT AUTHORITY CONTRACT ===\n"
            f"ACCOUNT: {profile.name} ({profile.profile_type.upper()})\n"
            f"ORGANIZATION: {profile.organization_name or 'Personal'}\n"
            f"AUDIT LOGGING: {'ENFORCED' if profile.chain_of_custody_enabled else 'STANDARD'}\n\n"
            f"1. AUTONOMOUS TOOLS (Auto-permitted):\n"
            + ("\n".join(permitted) if permitted else "   (Tools will be auto-discovered on first call)") + "\n\n"
            f"2. DELAYED TOOLS (Hold Queue with Cancel Window):\n"
            + ("\n".join(held) if held else "   (None configured yet)") + "\n\n"
            f"3. RESTRICTED TOOLS (Requires Human / Mobile Approval):\n"
            + ("\n".join(restricted) if restricted else "   (None configured yet)") + "\n\n"
            f"4. FORBIDDEN ACTIONS (Strictly Blocked by Gateway):\n"
            + ("\n".join(forbidden) if forbidden else "   (None configured yet)") + "\n\n"
            f"OPERATING DIRECTIVE:\n"
            f"Route every tool call through POST /v1/tools/execute. Previously unseen tools are\n"
            f"automatically classified by BrineLock AI and recorded in the user's guardrail set.\n"
            f"If a tool returns halted_for_approval, wait for user approval and retry with hitl_approval_token.\n"
            f"========================================="
        )

        return {
            "profile_id": profile.profile_id,
            "profile_name": profile.name,
            "profile_type": profile.profile_type,
            "organization_name": profile.organization_name,
            "jurisdiction": profile.jurisdiction,
            "allowed_tools": [r.tool_name for r in profile.rules.values() if r.mode == EnforcementMode.AUTO_PERMIT],
            "held_tools": [r.tool_name for r in profile.rules.values() if r.mode == EnforcementMode.HOLD_QUEUE],
            "restricted_tools": [r.tool_name for r in profile.rules.values() if r.mode == EnforcementMode.REQUIRE_APPROVAL],
            "forbidden_tools": [r.tool_name for r in profile.rules.values() if r.mode == EnforcementMode.STRICTLY_BLOCKED],
            "gateway_url": gateway_url,
            "manifest_prompt_block": prompt_block,
        }
