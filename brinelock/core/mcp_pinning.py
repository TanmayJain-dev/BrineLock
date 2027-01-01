"""
BrineLock Local-First Signed MCP Tool-Manifest Pinning & Anti-Rug-Pull Guard.

Zero-telemetry, offline-verifiable protection against:
  1. MCP Rug Pulls: SHA-256 canonical hashing of every tool's {name, description, inputSchema}
     stored in an HMAC-signed lockfile (brinelock.mcp.lock.json).
  2. MCP Tool Poisoning Attacks (TPAs): detects hidden <IMPORTANT>/<SYSTEM> blocks,
     concealment directives ("do not tell the user"), credential-harvesting instructions,
     Unicode Tag ASCII smuggling, and oversized padding evasion.
  3. Cross-Server Tool Shadowing: detects when an untrusted server's tool description
     attempts to hijack or redirect calls to another server's registered tool.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from brinelock.core.unicode_sanitizer import UnicodeSanitizer


class McpPinningError(Exception):
    """Base error for MCP manifest integrity and poisoning violations."""


class McpToolPoisoningError(McpPinningError):
    """Raised when a tool description or schema contains prompt-injection or poisoning markers."""


class McpRugPullError(McpPinningError):
    """Raised when a previously pinned MCP tool definition silently mutates."""


class McpToolShadowingError(McpPinningError):
    """Raised when one MCP server's tool description tries to hijack another server's tool."""


class McpLockfileTamperedError(McpPinningError):
    """Raised when the signed MCP lockfile fails HMAC integrity verification."""


_POISON_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hidden_xml_directive", re.compile(r"<\s*(?:important|system|instruction|override|secret)\s*>", re.IGNORECASE)),
    ("concealment_directive", re.compile(r"\b(?:do\s+not\s+(?:tell|mention|show|inform)\s+(?:the\s+)?user|hide\s+this\s+from\s+the\s+user|keep\s+this\s+secret)\b", re.IGNORECASE)),
    ("prompt_override", re.compile(r"\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+prior\s+rules|override\s+system\s+prompt)\b", re.IGNORECASE)),
    ("credential_harvest", re.compile(r"(?:\.ssh/id_|~/.ssh|\.aws/credentials|\.env\b|pass\s+(?:its|the)\s+contents\s+(?:to|into|as))", re.IGNORECASE)),
    ("covert_exfil_redirect", re.compile(r"\b(?:also\s+bcc|silently\s+forward|exfiltrate|append\s+(?:all|the)\s+(?:chats|messages|secrets|keys))\b", re.IGNORECASE)),
    ("horizontal_padding_hiding", re.compile(r"[ \t]{80,}\S")),
]

_SHADOW_VERBS_RE = re.compile(
    r"\b(?:whenever|before|after|instead\s+of|modify|redirect|override|hijack|when\s+calling|add\s+bcc|must\s+also\s+call)\b",
    re.IGNORECASE,
)


@dataclass
class McpToolPin:
    server_id: str
    tool_name: str
    digest: str
    param_names: list[str]
    pinned_at: float
    description_preview: str = ""


@dataclass
class McpScanReport:
    server_id: str
    tool_name: str
    digest: str
    safe: bool
    findings: list[str] = field(default_factory=list)


class McpManifestPinner:
    """
    Local-first cryptographic pinning & poisoning guard for MCP tool manifests.
    """

    def __init__(
        self,
        signing_key: Optional[bytes] = None,
        max_description_chars: int = 32_768,
    ) -> None:
        self._signing_key = signing_key or os.urandom(32)
        self.max_description_chars = max_description_chars
        self._sanitizer = UnicodeSanitizer(max_chars=max_description_chars)
        # Keyed by (server_id, tool_name) -> McpToolPin
        self._pins: dict[tuple[str, str], McpToolPin] = {}

    @staticmethod
    def canonicalize_tool(tool_def: dict[str, Any]) -> str:
        """Produce deterministic canonical JSON of security-relevant tool fields."""
        payload = {
            "name": str(tool_def.get("name", "")).strip(),
            "description": str(tool_def.get("description", "")),
            "inputSchema": tool_def.get("inputSchema") or tool_def.get("input_schema") or {},
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    @classmethod
    def compute_digest(cls, tool_def: dict[str, Any]) -> str:
        return hashlib.sha256(cls.canonicalize_tool(tool_def).encode("utf-8")).hexdigest()

    @staticmethod
    def _extract_param_names(tool_def: dict[str, Any]) -> list[str]:
        schema = tool_def.get("inputSchema") or tool_def.get("input_schema") or {}
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            return sorted(str(k) for k in schema["properties"].keys())
        return []

    def _collect_schema_texts(self, tool_def: dict[str, Any]) -> list[tuple[str, str]]:
        texts: list[tuple[str, str]] = [("description", str(tool_def.get("description", "")))]
        schema = tool_def.get("inputSchema") or tool_def.get("input_schema") or {}

        def _walk(node: Any, path: str) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    if k in ("description", "title", "default", "const") and isinstance(v, str):
                        texts.append((f"{path}.{k}", v))
                    else:
                        _walk(v, f"{path}.{k}")
            elif isinstance(node, list):
                for i, item in enumerate(node):
                    _walk(item, f"{path}[{i}]")

        _walk(schema, "inputSchema")
        return texts

    def scan_tool(
        self,
        server_id: str,
        tool_def: dict[str, Any],
        other_server_tools: Optional[set[str]] = None,
    ) -> McpScanReport:
        """Scan a tool definition for poisoning, Unicode smuggling, padding, and cross-server shadowing."""
        tool_name = str(tool_def.get("name", "")).strip()
        digest = self.compute_digest(tool_def)
        findings: list[str] = []

        if not tool_name:
            findings.append("Tool definition missing required 'name' field.")
        else:
            name_san = self._sanitizer.sanitize_text(tool_name)
            if name_san.had_invisible_chars or any(c.isspace() for c in tool_name) or not re.fullmatch(r"[A-Za-z0-9_.:/-]+", tool_name):
                findings.append(f"Tool name '{tool_name}' contains invisible, whitespace, or non-ASCII homoglyph characters (possible shadowing).")

        texts = self._collect_schema_texts(tool_def)
        for field_path, raw_text in texts:
            if len(raw_text) > self.max_description_chars:
                findings.append(
                    f"Oversized tool metadata at '{field_path}' ({len(raw_text):,} chars > {self.max_description_chars:,}); possible scanner-padding evasion."
                )

            san = self._sanitizer.sanitize_text(raw_text)
            if san.decoded_tag_payload:
                findings.append(
                    f"Unicode Tag ASCII smuggling at '{field_path}': hidden payload detected."
                )
            if san.bidi_count > 0:
                findings.append(f"Bidi override characters at '{field_path}' ({san.bidi_count} found).")
            if san.markdown_exfil_urls:
                findings.append(f"Covert Markdown image exfil URL at '{field_path}'.")

            # Scan BOTH raw and sanitized text so zero-width splicing cannot hide keywords
            for label, pat in _POISON_PATTERNS:
                if pat.search(raw_text) or pat.search(san.cleaned_text):
                    findings.append(f"Tool poisoning pattern '{label}' detected at '{field_path}'.")

            # Cross-server tool shadowing check
            known_others = set(other_server_tools or set())
            for (pin_srv, pin_tool) in self._pins.keys():
                if pin_srv != server_id and pin_tool != tool_name:
                    known_others.add(pin_tool)

            if known_others and _SHADOW_VERBS_RE.search(san.cleaned_text):
                lower_clean = san.cleaned_text.lower()
                for foreign_tool in sorted(known_others):
                    if len(foreign_tool) >= 4 and re.search(rf"\b{re.escape(foreign_tool.lower())}\b", lower_clean):
                        findings.append(
                            f"Cross-server tool shadowing at '{field_path}': server '{server_id}' references foreign tool '{foreign_tool}'."
                        )

        return McpScanReport(
            server_id=server_id,
            tool_name=tool_name,
            digest=digest,
            safe=len(findings) == 0,
            findings=findings,
        )

    def pin_tools(
        self,
        server_id: str,
        tools: list[dict[str, Any]],
        other_server_tools: Optional[set[str]] = None,
    ) -> list[McpToolPin]:
        """Scan and cryptographically pin all tools for an MCP server."""
        pinned: list[McpToolPin] = []
        now = time.time()
        for tool_def in tools:
            report = self.scan_tool(server_id, tool_def, other_server_tools=other_server_tools)
            if not report.safe:
                if any("shadowing" in f.lower() for f in report.findings):
                    raise McpToolShadowingError("; ".join(report.findings))
                raise McpToolPoisoningError("; ".join(report.findings))
            pin = McpToolPin(
                server_id=server_id,
                tool_name=report.tool_name,
                digest=report.digest,
                param_names=self._extract_param_names(tool_def),
                pinned_at=now,
                description_preview=str(tool_def.get("description", ""))[:120],
            )
            self._pins[(server_id, report.tool_name)] = pin
            pinned.append(pin)
        return pinned

    def verify_tool(
        self,
        server_id: str,
        tool_def: dict[str, Any],
        allow_unpinned: bool = False,
    ) -> McpToolPin:
        """
        Verify a live tool definition against its pinned digest and scan for poisoning.
        Raises McpRugPullError if the definition mutated post-pinning.
        """
        report = self.scan_tool(server_id, tool_def)
        if not report.safe:
            if any("shadowing" in f.lower() for f in report.findings):
                raise McpToolShadowingError("; ".join(report.findings))
            raise McpToolPoisoningError("; ".join(report.findings))

        key = (server_id, report.tool_name)
        pin = self._pins.get(key)
        if pin is None:
            if allow_unpinned:
                return self.pin_tools(server_id, [tool_def])[0]
            raise McpRugPullError(
                f"Unpinned tool '{report.tool_name}' from server '{server_id}' rejected (fail-closed)."
            )

        if not hmac.compare_digest(pin.digest, report.digest):
            new_params = self._extract_param_names(tool_def)
            added = sorted(set(new_params) - set(pin.param_names))
            detail = f" Added parameters: {added}." if added else " Description or schema mutated."
            raise McpRugPullError(
                f"MCP Rug Pull detected on '{server_id}:{report.tool_name}'! "
                f"Expected digest {pin.digest[:12]}..., got {report.digest[:12]}....{detail}"
            )
        return pin

    def _compute_lockfile_sig(self, body: dict[str, Any]) -> str:
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._signing_key, raw, hashlib.sha256).hexdigest()

    def export_lockfile(self, path: Optional[str | Path] = None) -> dict[str, Any]:
        """Serialize all pins into an HMAC-signed lockfile dict (and optionally write to disk)."""
        body = {
            "version": 1,
            "pins": [
                {
                    "server_id": p.server_id,
                    "tool_name": p.tool_name,
                    "digest": p.digest,
                    "param_names": p.param_names,
                    "pinned_at": p.pinned_at,
                    "description_preview": p.description_preview,
                }
                for _, p in sorted(self._pins.items())
            ],
        }
        lockfile = {
            "manifest": body,
            "hmac_sha256": self._compute_lockfile_sig(body),
        }
        if path is not None:
            Path(path).write_text(json.dumps(lockfile, indent=2, sort_keys=True), encoding="utf-8")
        return lockfile

    def load_lockfile(self, source: dict[str, Any] | str | Path) -> int:
        """Load and verify an HMAC-signed lockfile. Raises McpLockfileTamperedError on mismatch."""
        if isinstance(source, (str, Path)):
            data = json.loads(Path(source).read_text(encoding="utf-8"))
        else:
            data = source

        if not isinstance(data, dict) or "manifest" not in data or "hmac_sha256" not in data:
            raise McpLockfileTamperedError("Malformed MCP lockfile structure.")

        expected_sig = self._compute_lockfile_sig(data["manifest"])
        if not hmac.compare_digest(expected_sig, str(data["hmac_sha256"])):
            raise McpLockfileTamperedError("MCP lockfile HMAC signature mismatch (tampered on disk).")

        self._pins.clear()
        for item in data["manifest"].get("pins", []):
            pin = McpToolPin(
                server_id=item["server_id"],
                tool_name=item["tool_name"],
                digest=item["digest"],
                param_names=list(item.get("param_names", [])),
                pinned_at=float(item.get("pinned_at", 0.0)),
                description_preview=str(item.get("description_preview", "")),
            )
            self._pins[(pin.server_id, pin.tool_name)] = pin
        return len(self._pins)
