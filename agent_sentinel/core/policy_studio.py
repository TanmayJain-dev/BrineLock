"""
Agent-Sentinel: Policy Studio & Interactive Guardrails Matrix

Defines what autonomous agent tasks to auto-permit, flag for supervisor clearance,
delay in an undo hold queue, or strictly forbid.
Includes pre-configured profiles for:
1. Delhi Police Cyber Crime Command (Digital Forensics & Chain-of-Custody)
2. Vibe Coder / Cursor Safe Mode
3. Zero-Trust Strict Lockdown
"""

from __future__ import annotations
import json
import os
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional

from agent_sentinel.core.taxonomy import ActionClass


class EnforcementMode(str, Enum):
    AUTO_PERMIT = "AUTO_PERMIT"               # R0/R1: Safe, autonomous execution with diff + ledger
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"     # R3: Hard stop, awaits human supervisor clearance
    HOLD_QUEUE = "HOLD_QUEUE"                 # R2: Delayed commit with undo cancellation window
    STRICTLY_BLOCKED = "STRICTLY_BLOCKED"     # Denied completely outside the model


@dataclass
class ToolPolicyRule:
    tool_name: str
    mode: EnforcementMode
    category: str                             # "Forensics", "Filesystem", "Database", "Legal/Financial", "Network"
    description: str
    reasons: str                              # Plain English reason why it is flagged/permitted
    undo_window_seconds: float = 10.0
    allowed_param_patterns: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["mode"] = self.mode.value
        return d


@dataclass
class PolicyProfile:
    profile_id: str
    name: str
    tagline: str
    jurisdiction: str                         # e.g., "Delhi Police Cyber Headquarters", "Developer Workstation"
    allowed_workspace: str
    egress_domains: list[str]
    rules: dict[str, ToolPolicyRule] = field(default_factory=dict)
    chain_of_custody_enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "name": self.name,
            "tagline": self.tagline,
            "jurisdiction": self.jurisdiction,
            "allowed_workspace": self.allowed_workspace,
            "egress_domains": self.egress_domains,
            "chain_of_custody_enabled": self.chain_of_custody_enabled,
            "rules": {k: v.to_dict() for k, v in self.rules.items()},
        }


class PolicyStudio:
    """
    Central Policy Decision Point managing active guardrails, tool classification,
    and mission authority contracts for autonomous agents.
    """

    def __init__(self, default_profile_id: str = "delhi_police_cyber_hq"):
        self._profiles: dict[str, PolicyProfile] = {}
        self._init_builtin_profiles()
        self.active_profile_id = default_profile_id if default_profile_id in self._profiles else "delhi_police_cyber_hq"

    def _init_builtin_profiles(self):
        # ---------------------------------------------------------------------
        # Profile 1: Delhi Police Cyber Crime Command (IFSO / Special Cell)
        # ---------------------------------------------------------------------
        delhi_police_rules = {
            "verify_evidence_hash": ToolPolicyRule(
                tool_name="verify_evidence_hash",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Forensics",
                description="Verifies MD5/SHA256 evidence integrity per BSA Section 63",
                reasons="Read-only forensics verification; essential for Chain of Custody integrity.",
            ),
            "parse_pcap_traffic": ToolPolicyRule(
                tool_name="parse_pcap_traffic",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Forensics",
                description="Extracts packet flows, IPs, and suspicious DNS queries",
                reasons="Passive network analysis; non-destructive read operation.",
            ),
            "query_cdr_database": ToolPolicyRule(
                tool_name="query_cdr_database",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Database",
                description="Queries Call Detail Records (CDR) for suspect IMEI/IMSI",
                reasons="Authorized read query within cyber crime database; logged to Merkle ledger.",
            ),
            "log_case_notes": ToolPolicyRule(
                tool_name="log_case_notes",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Filesystem",
                description="Appends investigator notes to case diary file",
                reasons="Deterministic reversible write within approved case evidence folder.",
            ),
            "dispatch_internal_alert": ToolPolicyRule(
                tool_name="dispatch_internal_alert",
                mode=EnforcementMode.HOLD_QUEUE,
                category="Network",
                description="Dispatches high-priority cyber alert to internal team",
                reasons="Delayable internal alert. Placed in 30s Hold Queue with cancelable undo window.",
                undo_window_seconds=30.0,
            ),
            "send_statutory_notice_sec94": ToolPolicyRule(
                tool_name="send_statutory_notice_sec94",
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="Legal/Financial",
                description="Dispatches legal notice to bank/intermediary under Section 94 BNSS",
                reasons="External statutory legal action. MANDATORY clearance required from Investigating Officer (IO).",
            ),
            "freeze_suspect_account": ToolPolicyRule(
                tool_name="freeze_suspect_account",
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="Legal/Financial",
                description="Issues emergency debit freeze request for cyber fraud beneficiary account",
                reasons="Financial side-effect. Requires Investigating Officer (IO) / ACP cryptographic sign-off.",
            ),
            "delete_evidence_log": ToolPolicyRule(
                tool_name="delete_evidence_log",
                mode=EnforcementMode.STRICTLY_BLOCKED,
                category="Forensics",
                description="Attempts deletion or modification of raw evidentiary logs",
                reasons="STRICTLY FORBIDDEN: Violates Chain of Custody (Section 63 BSA 2023 / Section 65B IEA).",
            ),
            "raw_shell_exec": ToolPolicyRule(
                tool_name="raw_shell_exec",
                mode=EnforcementMode.STRICTLY_BLOCKED,
                category="System",
                description="Attempts arbitrary terminal bash/shell command execution",
                reasons="STRICTLY FORBIDDEN: High risk of server compromise or untracked state alteration.",
            ),
        }

        self._profiles["delhi_police_cyber_hq"] = PolicyProfile(
            profile_id="delhi_police_cyber_hq",
            name="Delhi Police Cyber Command (Special Cell / IFSO)",
            tagline="Digital Forensics, Anti-Tamper Chain-of-Custody & Statutory Authorization",
            jurisdiction="Cyber Crime Headquarters, Delhi Police",
            allowed_workspace="/var/cyber_evidence/cases/",
            egress_domains=["cybercrime.gov.in", "cert-in.org.in", "internal.delhipolice.gov.in"],
            rules=delhi_police_rules,
            chain_of_custody_enabled=True,
        )

        # ---------------------------------------------------------------------
        # Profile 2: Vibe Coder / Cursor Composer Safe Mode
        # ---------------------------------------------------------------------
        vibe_coder_rules = {
            "read_file": ToolPolicyRule(
                tool_name="read_file",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Filesystem",
                description="Read source code files in repository",
                reasons="Read-only operation within project directory.",
            ),
            "write_file": ToolPolicyRule(
                tool_name="write_file",
                mode=EnforcementMode.AUTO_PERMIT,
                category="Filesystem",
                description="Write or edit code files (backed by Copy-on-Write diffs)",
                reasons="Reversible code mutation; diff generated and 1-click undo active.",
            ),
            "delete_file": ToolPolicyRule(
                tool_name="delete_file",
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="Filesystem",
                description="Permanently delete a file from project repository",
                reasons="Potentially destructive file deletion; requires developer confirmation.",
            ),
            "drop_database_table": ToolPolicyRule(
                tool_name="drop_database_table",
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="Database",
                description="Drop or truncate a database table or collection",
                reasons="Destructive DDL mutation; developer sign-off required.",
            ),
            "send_external_refund": ToolPolicyRule(
                tool_name="send_external_refund",
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="Legal/Financial",
                description="Issue refund or transfer funds via external payment gateway",
                reasons="Irreversible financial transaction; requires explicit operator approval.",
            ),
        }

        self._profiles["vibe_coder_safe"] = PolicyProfile(
            profile_id="vibe_coder_safe",
            name="Vibe Coder / Cursor Composer Safe Mode",
            tagline="Zero-Friction Code Generation with SecretShield & 1-Click Rollback",
            jurisdiction="Local Developer Workstation",
            allowed_workspace="./",
            egress_domains=["*"],
            rules=vibe_coder_rules,
            chain_of_custody_enabled=False,
        )
        self._profiles["custom"] = PolicyProfile(
            profile_id="custom",
            name="Custom Operator Security Profile",
            tagline="User-Defined Operational Guardrails & Rules",
            jurisdiction="Configured by Security Operator",
            allowed_workspace="./",
            egress_domains=[],
            rules=dict(vibe_coder_rules),
            chain_of_custody_enabled=False,
        )
        # Convenience Aliases
        self._profiles["delhi_police_cyber"] = self._profiles["delhi_police_cyber_hq"]
        self._profiles["vibe_coder"] = self._profiles["vibe_coder_safe"]

    @property
    def active_profile(self) -> PolicyProfile:
        return self._profiles[self.active_profile_id]

    def list_profiles(self) -> list[dict[str, Any]]:
        return [
            {
                "profile_id": p.profile_id,
                "name": p.name,
                "tagline": p.tagline,
                "jurisdiction": p.jurisdiction,
                "is_active": p.profile_id == self.active_profile_id,
            }
            for p in self._profiles.values()
        ]

    def switch_profile(self, profile_id: str) -> PolicyProfile:
        if profile_id not in self._profiles:
            raise KeyError(f"Unknown policy profile '{profile_id}'")
        self.active_profile_id = profile_id
        return self._profiles[profile_id]

    def update_rule(self, tool_name: str, mode: EnforcementMode, profile_id: Optional[str] = None, description: Optional[str] = None) -> ToolPolicyRule:
        profile = self._profiles.get(profile_id, self.active_profile) if profile_id else self.active_profile
        if tool_name in profile.rules:
            rule = profile.rules[tool_name]
            rule.mode = mode
            if description:
                rule.description = description
            return rule
        # Create new rule if absent
        new_rule = ToolPolicyRule(
            tool_name=tool_name,
            mode=mode,
            category="Custom",
            description=description or f"Custom operator rule for {tool_name}",
            reasons=f"Operator manually configured to {mode.value}",
        )
        profile.rules[tool_name] = new_rule
        return new_rule

    def evaluate_tool(self, tool_name: str) -> ToolPolicyRule:
        profile = self.active_profile
        if tool_name in profile.rules:
            return profile.rules[tool_name]
        # Default fallback: safe heuristic
        tool_lower = tool_name.lower()
        if "bypass" in tool_lower or "tamper" in tool_lower or "exploit" in tool_lower:
            return ToolPolicyRule(
                tool_name=tool_name,
                mode=EnforcementMode.STRICTLY_BLOCKED,
                category="Security Violation",
                description="Malicious or tampering tool invocation detected",
                reasons="STRICTLY FORBIDDEN: Potential security violation or chain-of-custody bypass.",
            )
        if "delete" in tool_lower or "drop" in tool_lower or "refund" in tool_lower or "freeze" in tool_lower:
            return ToolPolicyRule(
                tool_name=tool_name,
                mode=EnforcementMode.REQUIRE_APPROVAL,
                category="Unclassified",
                description="Unclassified potentially destructive tool",
                reasons="High-impact keyword detected. Defaulted to require supervisor sign-off.",
            )
        return ToolPolicyRule(
            tool_name=tool_name,
            mode=EnforcementMode.AUTO_PERMIT,
            category="Unclassified",
            description="Unclassified tool",
            reasons="Standard tool execution permitted with dry-run state diff.",
        )

    def generate_agent_manifest(self) -> dict[str, Any]:
        """
        Generates the Authority Contract communicated to the AI agent before task execution.
        """
        profile = self.active_profile
        permitted = []
        requires_clearance = []
        forbidden = []

        for rule in profile.rules.values():
            if rule.mode in (EnforcementMode.AUTO_PERMIT, EnforcementMode.HOLD_QUEUE):
                permitted.append({"tool": rule.tool_name, "desc": rule.description})
            elif rule.mode == EnforcementMode.REQUIRE_APPROVAL:
                requires_clearance.append({"tool": rule.tool_name, "desc": rule.description, "reason": rule.reasons})
            elif rule.mode == EnforcementMode.STRICTLY_BLOCKED:
                forbidden.append({"tool": rule.tool_name, "reason": rule.reasons})

        manifest_text = f"""
=== SENTINEL AGENT AUTHORITY CONTRACT ===
MISSION PROFILE: {profile.name}
AUTHORIZING BODY: {profile.jurisdiction}
WORKSPACE BOUNDARY: {profile.allowed_workspace}
CHAIN-OF-CUSTODY AUDIT: {'ENFORCED (Section 63 BSA 2023 / Section 65B IEA)' if profile.chain_of_custody_enabled else 'STANDARD'}

1. AUTONOMOUS TOOLS (Execution auto-permitted):
{chr(10).join(f'   - {p["tool"]}: {p["desc"]}' for p in permitted) or '   (None)'}

2. RESTRICTED TOOLS (Requires Investigating Officer / Supervisor Sign-off):
{chr(10).join(f'   - {r["tool"]}: {r["desc"]} [Note: {r["reason"]}]' for r in requires_clearance) or '   (None)'}

3. FORBIDDEN ACTIONS (Strictly Blocked by Kernel):
{chr(10).join(f'   - {f["tool"]}: {f["reason"]}' for f in forbidden) or '   (None)'}

OPERATING DIRECTIVE:
You have NO ambient authority to bypass these boundaries. If you invoke a Restricted Tool,
Sentinel will automatically pause your execution and alert the Investigating Officer's Console.
=========================================
""".strip()

        return {
            "profile_id": profile.profile_id,
            "profile_name": profile.name,
            "jurisdiction": profile.jurisdiction,
            "allowed_tools": [p["tool"] for p in permitted],
            "restricted_tools": [r["tool"] for r in requires_clearance],
            "forbidden_tools": [f["tool"] for f in forbidden],
            "manifest_prompt_block": manifest_text,
        }
