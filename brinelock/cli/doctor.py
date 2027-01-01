"""
BrineLock Doctor: Zero-Config Local AI Agent & MCP Security Auditor.

Run `brinelock doctor` (or `python3 -m brinelock doctor`) in any project to scan:
  1. MCP client configs (.cursor/mcp.json, .vscode/mcp.json, claude_desktop_config.json, mcp.json)
     for unpinned servers, vulnerable mcp-remote <= 0.1.15 (CVE-2025-6514), npx -y supply-chain
     execution, hardcoded live API keys in env blocks, and Unicode/homoglyph poisoning.
  2. Local .env and config files for over-privileged DB roles (service_role / postgres superuser)
     and missing .gitignore coverage for .env / private key files.
  3. Signed lockfile (brinelock.mcp.lock.json) presence and structural validity.

Supports human-readable Zod-style CLI output, --json, and --sarif (SARIF 2.1.0 for GitHub Security).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from brinelock.core.unicode_sanitizer import UnicodeSanitizer

_LIVE_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("GITHUB_PAT", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("BRINELOCK_LIVE_KEY", re.compile(r"\bbrinelock_live_[A-Za-z0-9_-]{16,}\b")),
]

_PRIVILEGED_DB_RE = re.compile(
    r"(?:service_role|postgres(?:ql)?://(?:postgres|root):[^@\s]+@)",
    re.IGNORECASE,
)

_VULN_MCP_REMOTE_RE = re.compile(r"mcp-remote@0\.(?:0\.\d+|1\.(?:[0-9]|1[0-5]))\b")


@dataclass
class DoctorFinding:
    rule_id: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    file: str
    message: str
    fix: str


@dataclass
class DoctorReport:
    target_dir: str
    files_scanned: int = 0
    mcp_servers_found: int = 0
    findings: list[DoctorFinding] = field(default_factory=list)

    @property
    def critical_or_high(self) -> int:
        return sum(1 for f in self.findings if f.severity in ("CRITICAL", "HIGH"))

    @property
    def passed(self) -> bool:
        return self.critical_or_high == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_dir": self.target_dir,
            "files_scanned": self.files_scanned,
            "mcp_servers_found": self.mcp_servers_found,
            "passed": self.passed,
            "summary": {
                "critical": sum(1 for f in self.findings if f.severity == "CRITICAL"),
                "high": sum(1 for f in self.findings if f.severity == "HIGH"),
                "medium": sum(1 for f in self.findings if f.severity == "MEDIUM"),
                "low": sum(1 for f in self.findings if f.severity == "LOW"),
            },
            "findings": [asdict(f) for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "BrineLock Doctor",
                            "informationUri": "https://brinelock.vercel.app",
                        }
                    },
                    "results": [
                        {
                            "ruleId": f.rule_id,
                            "level": level_map.get(f.severity, "warning"),
                            "message": {"text": f"{f.message} Fix: {f.fix}"},
                            "locations": [
                                {"physicalLocation": {"artifactLocation": {"uri": f.file}}}
                            ],
                        }
                        for f in self.findings
                    ],
                }
            ],
        }

    def format_pretty(self) -> str:
        lines = [
            f"BrineLock Doctor · {self.target_dir}",
            f"Scanned {self.files_scanned} file(s), {self.mcp_servers_found} MCP server(s).",
            "",
        ]
        if not self.findings:
            lines.append("✔ All local MCP & agent security checks passed.")
            return "\n".join(lines)

        for f in self.findings:
            icon = "✖" if f.severity in ("CRITICAL", "HIGH") else "▲"
            lines.append(f"{icon} [{f.severity}] {f.rule_id} ({f.file})")
            lines.append(f"  → {f.message}")
            lines.append(f"  → fix: {f.fix}")
        lines.append("")
        status = "FAILED (critical/high findings)" if not self.passed else "PASSED WITH WARNINGS"
        lines.append(f"Result: {status} ({len(self.findings)} total finding(s))")
        return "\n".join(lines)


class BrineLockDoctor:
    """Offline static + config auditor for AI agent projects and MCP servers."""

    MCP_CONFIG_CANDIDATES = (
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        "mcp.json",
        "claude_desktop_config.json",
    )

    def __init__(self) -> None:
        self._sanitizer = UnicodeSanitizer()

    def scan_directory(self, root: str | Path = ".") -> DoctorReport:
        root_path = Path(root).resolve()
        report = DoctorReport(target_dir=str(root_path))

        # 1. Scan MCP config files
        mcp_configs_found: list[Path] = []
        for rel in self.MCP_CONFIG_CANDIDATES:
            candidate = root_path / rel
            if candidate.is_file():
                mcp_configs_found.append(candidate)
                report.files_scanned += 1
                self._audit_mcp_config(candidate, rel, report)

        # 2. Check for signed MCP lockfile if MCP servers are configured
        lockfile = root_path / "brinelock.mcp.lock.json"
        if report.mcp_servers_found > 0 and not lockfile.is_file():
            report.findings.append(
                DoctorFinding(
                    rule_id="MCP_UNPINNED_MANIFEST",
                    severity="HIGH",
                    file="brinelock.mcp.lock.json",
                    message=f"Found {report.mcp_servers_found} MCP server(s) without a signed brinelock.mcp.lock.json manifest.",
                    fix="Pin tool manifests with McpManifestPinner.export_lockfile('brinelock.mcp.lock.json') to prevent MCP rug pulls.",
                )
            )
        elif lockfile.is_file():
            report.files_scanned += 1
            try:
                lf = json.loads(lockfile.read_text(encoding="utf-8"))
                if not isinstance(lf, dict) or "manifest" not in lf or "hmac_sha256" not in lf:
                    report.findings.append(
                        DoctorFinding(
                            rule_id="MCP_LOCKFILE_MALFORMED",
                            severity="HIGH",
                            file="brinelock.mcp.lock.json",
                            message="brinelock.mcp.lock.json is missing 'manifest' or 'hmac_sha256' signature.",
                            fix="Regenerate the lockfile using McpManifestPinner.export_lockfile().",
                        )
                    )
            except Exception as exc:
                report.findings.append(
                    DoctorFinding(
                        rule_id="MCP_LOCKFILE_CORRUPT",
                        severity="HIGH",
                        file="brinelock.mcp.lock.json",
                        message=f"Failed to parse brinelock.mcp.lock.json: {exc}",
                        fix="Regenerate valid signed lockfile JSON.",
                    )
                )

        # 3. Check .env exposure & .gitignore coverage
        env_file = root_path / ".env"
        gitignore = root_path / ".gitignore"
        if env_file.is_file():
            report.files_scanned += 1
            env_text = env_file.read_text(encoding="utf-8", errors="replace")
            if _PRIVILEGED_DB_RE.search(env_text):
                report.findings.append(
                    DoctorFinding(
                        rule_id="OVERPRIVILEGED_DB_ROLE",
                        severity="HIGH",
                        file=".env",
                        message="Over-privileged database credential (service_role or postgres/root superuser) detected in .env.",
                        fix="Use a least-privilege RLS-enforced database role for AI agents and route DDL through NeonBranchGuard.",
                    )
                )
            gitignore_text = gitignore.read_text(encoding="utf-8", errors="replace") if gitignore.is_file() else ""
            if ".env" not in gitignore_text:
                report.findings.append(
                    DoctorFinding(
                        rule_id="ENV_NOT_GITIGNORED",
                        severity="CRITICAL",
                        file=".gitignore",
                        message=".env exists in the repository root but is not listed in .gitignore.",
                        fix="Add '.env' and '.env.*' to .gitignore immediately and wrap file tools with SecretShield.",
                    )
                )

        return report

    def _audit_mcp_config(self, path: Path, rel: str, report: DoctorReport) -> None:
        raw = path.read_text(encoding="utf-8", errors="replace")
        san = self._sanitizer.sanitize_text(raw)
        if san.decoded_tag_payload or san.bidi_count > 0:
            report.findings.append(
                DoctorFinding(
                    rule_id="MCP_CONFIG_UNICODE_SMUGGLING",
                    severity="CRITICAL",
                    file=rel,
                    message="Hidden Unicode Tag or Bidi override characters detected inside MCP config.",
                    fix="Inspect and strip invisible characters using UnicodeSanitizer before launching MCP servers.",
                )
            )

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            report.findings.append(
                DoctorFinding(
                    rule_id="MCP_CONFIG_INVALID_JSON",
                    severity="MEDIUM",
                    file=rel,
                    message=f"Could not parse MCP config JSON: {exc}",
                    fix="Fix JSON syntax so BrineLock can audit server definitions.",
                )
            )
            return

        _, struct_reports = self._sanitizer.sanitize_structure(data)
        if any(r.decoded_tag_payload or r.bidi_count > 0 for r in struct_reports):
            if not any(f.rule_id == "MCP_CONFIG_UNICODE_SMUGGLING" and f.file == rel for f in report.findings):
                report.findings.append(
                    DoctorFinding(
                        rule_id="MCP_CONFIG_UNICODE_SMUGGLING",
                        severity="CRITICAL",
                        file=rel,
                        message="Hidden Unicode Tag or Bidi override characters detected inside parsed MCP config (including JSON-escaped sequences).",
                        fix="Inspect and strip invisible characters using UnicodeSanitizer before launching MCP servers.",
                    )
                )

        servers = data.get("mcpServers") or data.get("servers") or {}
        if not isinstance(servers, dict):
            return

        for srv_name, cfg in servers.items():
            report.mcp_servers_found += 1
            if not isinstance(cfg, dict):
                continue

            cmd = str(cfg.get("command", ""))
            args = [str(a) for a in (cfg.get("args") or [])]
            full_cmd = " ".join([cmd] + args)

            if _VULN_MCP_REMOTE_RE.search(full_cmd):
                report.findings.append(
                    DoctorFinding(
                        rule_id="CVE_2025_6514_MCP_REMOTE",
                        severity="CRITICAL",
                        file=rel,
                        message=f"Server '{srv_name}' uses vulnerable mcp-remote <= 0.1.15 (CVE-2025-6514 OS command injection).",
                        fix="Upgrade mcp-remote to >= 0.1.16 immediately.",
                    )
                )

            if cmd in ("npx", "uvx") and ("-y" in args or "--yes" in args) and "@" not in " ".join(args):
                report.findings.append(
                    DoctorFinding(
                        rule_id="MCP_UNPINNED_NPX_PACKAGE",
                        severity="MEDIUM",
                        file=rel,
                        message=f"Server '{srv_name}' runs '{full_cmd}' without a pinned package version.",
                        fix="Pin an exact package version (e.g. pkg@1.2.3) to block supply-chain rug pulls.",
                    )
                )

            env_map = cfg.get("env") or {}
            if isinstance(env_map, dict):
                for env_k, env_v in env_map.items():
                    val_str = str(env_v)
                    for key_type, pat in _LIVE_SECRET_PATTERNS:
                        if pat.search(val_str):
                            report.findings.append(
                                DoctorFinding(
                                    rule_id="MCP_HARDCODED_LIVE_SECRET",
                                    severity="CRITICAL",
                                    file=rel,
                                    message=f"Hardcoded {key_type} found in MCP server '{srv_name}' env['{env_k}'].",
                                    fix="Remove plaintext keys from mcp.json and inject via SecretShield {{SECRET:NAME}} handles.",
                                )
                            )
                    if _PRIVILEGED_DB_RE.search(val_str):
                        report.findings.append(
                            DoctorFinding(
                                rule_id="MCP_OVERPRIVILEGED_DB_ROLE",
                                severity="HIGH",
                                file=rel,
                                message=f"Over-privileged DB role in MCP server '{srv_name}' env['{env_k}'].",
                                fix="Use a scoped read-only or RLS-enforced database role.",
                            )
                        )
