"""
BrineLock: Dynamic User & Organization Policy Studio (v1.6)

Allows individual users and organizations to create, customize, and enforce
their own tool guardrail profiles, approval boundaries, and agent manifests.
"""

from __future__ import annotations
import json
import os
import time
from enum import Enum
from dataclasses import dataclass, field, asdict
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
    category: str = "Custom"
    description: str = ""
    reasons: str = ""
    undo_window_seconds: float = 10.0
    allowed_param_patterns: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "mode": self.mode.value,
            "category": self.category,
            "description": self.description,
            "reasons": self.reasons,
            "undo_window_seconds": self.undo_window_seconds,
            "allowed_param_patterns": self.allowed_param_patterns,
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
    Dynamic User & Organization Guardrail Management Engine.
    """

    def __init__(self, default_profile_id: str = "personal_default"):
        self._profiles: dict[str, PolicyProfile] = {}
        self._build_default_profiles()
        self.active_profile_id = default_profile_id if default_profile_id in self._profiles else "personal_default"

    def _build_default_profiles(self):
        personal_rules = {
            "read_file": ToolPolicyRule(
                tool_name="read_file",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Filesystem",
                description="Read files inside the authorized workspace",
                reasons="Read-only inspection with zero side effects.",
            ),
            "write_file": ToolPolicyRule(
                tool_name="write_file",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Filesystem",
                description="Create or edit files with Copy-on-Write snapshot rollback",
                reasons="Reversible local mutation backed by Saga undo.",
            ),
            "send_email": ToolPolicyRule(
                tool_name="send_email",
                mode=EnforcementMode.HOLD_QUEUE,
                category="Messaging",
                description="Send an outbound email or notification",
                reasons="External communication held briefly for operator cancellation.",
                undo_window_seconds=15.0,
            ),
            "delete_file": ToolPolicyRule(
                tool_name="delete_file",
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="Filesystem",
                description="Permanently delete a file from disk",
                reasons="Destructive action requiring explicit human approval.",
            ),
            "raw_shell_exec": ToolPolicyRule(
                tool_name="raw_shell_exec",
                mode=EnforcementMode.STRICTLY_BLOCKED,
                category="System",
                description="Execute arbitrary shell commands outside sandboxed tools",
                reasons="Blocked by default unless explicitly permitted by operator.",
            ),
        }

        self._profiles["personal_default"] = PolicyProfile(
            profile_id="personal_default",
            name="Personal Workspace",
            profile_type="user",
            organization_name="Personal",
            tagline="Customizable rules for individual developers and autonomous agents",
            jurisdiction="User Workspace",
            allowed_workspace="./",
            egress_domains=[],
            rules=personal_rules,
            chain_of_custody_enabled=True,
        )

        org_rules = {
            "read_file": ToolPolicyRule(
                tool_name="read_file",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Filesystem",
                description="Read approved repository or knowledge-base files",
                reasons="Read-only access within organization boundary.",
            ),
            "write_file": ToolPolicyRule(
                tool_name="write_file",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Filesystem",
                description="Modify workspace files with full audit trail",
                reasons="Tracked and reversible via Saga compensation.",
            ),
            "send_external_refund": ToolPolicyRule(
                tool_name="send_external_refund",
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="Financial",
                description="Issue customer refund or payment transfer",
                reasons="Irreversible financial action; requires supervisor sign-off.",
            ),
            "drop_database_table": ToolPolicyRule(
                tool_name="drop_database_table",
                mode=EnforcementMode.STRICTLY_BLOCKED,
                category="Database",
                description="Drop or truncate production database tables",
                reasons="Blocked under organization data-retention policy.",
            ),
        }

        self._profiles["org_default"] = PolicyProfile(
            profile_id="org_default",
            name="Organization Workspace",
            profile_type="organization",
            organization_name="My Organization",
            tagline="Shared team guardrails, audit logging, and mobile approval gates",
            jurisdiction="Organization Policy",
            allowed_workspace="./",
            egress_domains=[],
            rules=org_rules,
            chain_of_custody_enabled=True,
        )

        # Backwards compatibility profiles
        cyber_rules = dict(org_rules)
        cyber_rules["verify_evidence_hash"] = ToolPolicyRule(
            tool_name="verify_evidence_hash",
            mode=EnforcementMode.AUTO_PERMIT,
            category="Forensics",
            description="Verify SHA-256 integrity hash",
            reasons="Forensic integrity check auto-permitted.",
        )
        cyber_rules["send_statutory_notice_sec94"] = ToolPolicyRule(
            tool_name="send_statutory_notice_sec94",
            mode=EnforcementMode.REQUIRE_APPROVAL,
            category="Legal",
            description="Issue Section 94 BNSS statutory notice",
            reasons="Statutory notice requires Investigating Officer sign-off.",
        )
        cyber_rules["delete_evidence_log"] = ToolPolicyRule(
            tool_name="delete_evidence_log",
            mode=EnforcementMode.STRICTLY_BLOCKED,
            category="Security",
            description="Delete forensic chain-of-custody logs",
            reasons="Destruction of digital evidence is strictly forbidden.",
        )
        cyber_profile = PolicyProfile(
            profile_id="delhi_police_cyber_hq",
            name="Delhi Police Cyber Crime Command",
            profile_type="organization",
            organization_name="Delhi Police Cyber Cell",
            tagline="Digital Forensics & Chain-of-Custody",
            jurisdiction="Section 63 BSA 2023 / Section 65B IEA",
            allowed_workspace="./",
            rules=cyber_rules,
            chain_of_custody_enabled=True,
        )
        self._profiles["delhi_police_cyber_hq"] = cyber_profile
        self._profiles["delhi_police_cyber"] = cyber_profile
        self._profiles["vibe_coder_safe"] = self._profiles["personal_default"]
        self._profiles["custom"] = PolicyProfile(
            profile_id="custom",
            name="Custom Sandbox Policy",
            profile_type="user",
            organization_name="Custom",
            tagline="Custom policies",
            allowed_workspace="./",
            rules=dict(personal_rules),
            chain_of_custody_enabled=True,
        )

    @property
    def active_profile(self) -> PolicyProfile:
        return self._profiles[self.active_profile_id]

    def list_profiles(self) -> list[dict[str, Any]]:
        # Deduplicate aliased profiles in listing
        seen = set()
        out = []
        for p in self._profiles.values():
            if p.profile_id in seen:
                continue
            seen.add(p.profile_id)
            out.append({
                "profile_id": p.profile_id,
                "name": p.name,
                "profile_type": p.profile_type,
                "organization_name": p.organization_name,
                "tagline": p.tagline,
                "jurisdiction": p.jurisdiction,
                "rule_count": len(p.rules),
                "is_active": p.profile_id == self.active_profile_id,
            })
        return out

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
                    allowed_param_patterns=dict(r.allowed_param_patterns),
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
            return rule

        new_rule = ToolPolicyRule(
            tool_name=tool_name,
            mode=mode,
            category=category or "Custom",
            description=description or f"Custom guardrail rule for {tool_name}",
            reasons=reasons or f"Configured by operator to {mode.value}",
            undo_window_seconds=undo_window_seconds if undo_window_seconds is not None else 10.0,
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

    def evaluate_tool(self, tool_name: str) -> ToolPolicyRule:
        profile = self.active_profile
        if tool_name in profile.rules:
            return profile.rules[tool_name]
        tool_lower = tool_name.lower()
        if "bypass" in tool_lower or "tamper" in tool_lower or "exploit" in tool_lower:
            return ToolPolicyRule(
                tool_name=tool_name,
                mode=EnforcementMode.STRICTLY_BLOCKED,
                category="Security Violation",
                description="Potentially malicious or tampering tool invocation",
                reasons="Blocked by default security heuristic.",
            )
        if any(k in tool_lower for k in ("delete", "drop", "refund", "freeze", "transfer", "wire")):
            return ToolPolicyRule(
                tool_name=tool_name,
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="High Impact",
                description="Unclassified high-impact tool",
                reasons="High-impact keyword detected. Defaulted to require operator sign-off.",
            )
        return ToolPolicyRule(
            tool_name=tool_name,
            mode=EnforcementMode.AUTO_PERMIT,
            category="Unclassified",
            description="Unclassified tool",
            reasons="Standard tool execution permitted with dry-run state diff.",
        )

    def generate_agent_manifest(self) -> dict[str, Any]:
        profile = self.active_profile
        permitted, restricted, held, forbidden = [], [], [], []

        for rule in profile.rules.values():
            if rule.mode == EnforcementMode.AUTO_PERMIT:
                permitted.append(f"- {rule.tool_name}: {rule.description}")
            elif rule.mode == EnforcementMode.HOLD_QUEUE:
                held.append(f"- {rule.tool_name}: {rule.description} ({rule.undo_window_seconds}s hold window)")
            elif rule.mode == EnforcementMode.REQUIRE_APPROVAL:
                restricted.append(f"- {rule.tool_name}: {rule.description} [{rule.reasons}]")
            elif rule.mode == EnforcementMode.STRICTLY_BLOCKED:
                forbidden.append(f"- {rule.tool_name}: {rule.reasons}")

        prompt_block = (
            f"=== BRINELOCK AGENT AUTHORITY CONTRACT ===\n"
            f"PROFILE: {profile.name} ({profile.profile_type.upper()})\n"
            f"ORGANIZATION: {profile.organization_name or 'Personal'}\n"
            f"WORKSPACE BOUNDARY: {profile.allowed_workspace}\n"
            f"AUDIT LOGGING: {'ENFORCED' if profile.chain_of_custody_enabled else 'STANDARD'}\n\n"
            f"1. AUTONOMOUS TOOLS (Auto-permitted):\n"
            + ("\n".join(permitted) if permitted else "   (None configured)") + "\n\n"
            f"2. DELAYED TOOLS (Hold Queue with Cancel Window):\n"
            + ("\n".join(held) if held else "   (None configured)") + "\n\n"
            f"3. RESTRICTED TOOLS (Requires Human / Mobile Approval):\n"
            + ("\n".join(restricted) if restricted else "   (None configured)") + "\n\n"
            f"4. FORBIDDEN ACTIONS (Strictly Blocked by Gateway):\n"
            + ("\n".join(forbidden) if forbidden else "   (None configured)") + "\n\n"
            f"OPERATING DIRECTIVE:\n"
            f"You have NO ambient authority to bypass these boundaries. Restricted tools pause execution\n"
            f"and notify the operator via Dashboard, Telegram, or WhatsApp until signed approval is granted.\n"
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
            "manifest_prompt_block": prompt_block,
        }
