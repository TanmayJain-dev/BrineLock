"""
Agent-Sentinel: SecretShield™ & Secret-Blind Handles

Prevents autonomous agents from reading or leaking credentials (.env files, SSH keys, API keys).
Implements the Secret-Blind Handle pattern: the model sees only opaque placeholders like
`{{SECRET:stripe_live}}`, which are resolved at the network layer only for allowlisted hosts.
"""

from __future__ import annotations
import base64
import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

from agent_sentinel.core.exceptions import SentinelError


class SecretShieldViolationError(SentinelError):
    """Raised when an agent attempts unauthorized access to protected credentials or .env files."""
    def __init__(self, target: str, reason: str):
        super().__init__(f"SecretShield Blocked: Unauthorized access to '{target}'. {reason}")
        self.target = target
        self.reason = reason


@dataclass
class RegisteredSecret:
    name: str
    value: str
    allowed_hosts: list[str]
    allowed_slots: list[str] = field(default_factory=lambda: ["headers.authorization"])


class SecretShield:
    """
    Automatic credential detector, .env firewall, and Secret-Blind Handle vault.
    """

    PROTECTED_FILE_PATTERNS = [
        r"(?i)\.env(\.[a-z0-9_-]+)?$",
        r"(?i)id_rsa(\.pub)?$",
        r"(?i)id_ed25519(\.pub)?$",
        r"(?i).*\.pem$",
        r"(?i).*\.key$",
        r"(?i)credentials\.json$",
        r"(?i)service[-_]?account.*\.json$",
        r"(?i)\.aws/credentials$",
        r"(?i)\.git-credentials$",
    ]

    SECRET_REGEX_PATTERNS = [
        (r"sk-[A-Za-z0-9]{24,}", "OPENAI_API_KEY"),
        (r"sk-ant-[A-Za-z0-9_\-]{32,}", "ANTHROPIC_API_KEY"),
        (r"sk_live_[A-Za-z0-9]{24,}", "STRIPE_LIVE_KEY"),
        (r"ghp_[A-Za-z0-9]{36,}", "GITHUB_TOKEN"),
        (r"AKIA[0-9A-Z]{16}", "AWS_ACCESS_KEY_ID"),
        (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "SSH_PRIVATE_KEY"),
    ]

    def __init__(self, allow_env_read: bool = False):
        self.allow_env_read = allow_env_read
        self._vault: dict[str, RegisteredSecret] = {}

    def register_secret(
        self,
        name: str,
        value: str,
        allowed_hosts: list[str],
        allowed_slots: Optional[list[str]] = None,
    ) -> str:
        """
        Stores a real credential and returns its safe secret-blind handle.
        """
        slots = [s.lower() for s in (allowed_slots or ["headers.authorization"])]
        self._vault[name] = RegisteredSecret(
            name=name,
            value=value,
            allowed_hosts=[h.lower() for h in allowed_hosts],
            allowed_slots=slots,
        )
        return f"{{{{SECRET:{name}}}}}"

    def get_handle(self, name: str) -> str:
        return f"{{{{SECRET:{name}}}}}"

    def resolve_headers(self, headers: dict[str, str], destination_url: str) -> dict[str, str]:
        """
        Substitutes {{SECRET:name}} placeholders in headers ONLY for allowlisted destination domains.
        """
        parsed = urlparse(destination_url)
        dest_host = parsed.netloc.split(":")[0].lower()

        resolved = dict(headers)
        for header_key, header_val in list(resolved.items()):
            slot_id = f"headers.{header_key.lower()}"

            # Check if header contains a secret handle
            matches = re.findall(r"\{\{SECRET:([A-Za-z0-9_]+)\}\}", str(header_val))
            for secret_name in matches:
                sec = self._vault.get(secret_name)
                if not sec:
                    continue

                # Verify destination host permission
                if dest_host not in sec.allowed_hosts and not any(h == "*" or (h.startswith("*.") and dest_host.endswith(h[1:])) for h in sec.allowed_hosts):
                    raise SecretShieldViolationError(
                        target=secret_name,
                        reason=f"Destination domain '{dest_host}' is not in allowed hosts {sec.allowed_hosts}",
                    )

                # Verify slot permission
                if slot_id not in sec.allowed_slots and "headers.*" not in sec.allowed_slots:
                    raise SecretShieldViolationError(
                        target=secret_name,
                        reason=f"Header slot '{header_key}' is not in permitted slots {sec.allowed_slots}",
                    )

                # Safe substitution
                resolved[header_key] = resolved[header_key].replace(f"{{{{SECRET:{secret_name}}}}}", sec.value)

        return resolved

    def is_secret_path(self, path: str) -> bool:
        norm = os.path.normpath(path)
        base = os.path.basename(norm)
        for pattern in self.PROTECTED_FILE_PATTERNS:
            if re.search(pattern, base) or re.search(pattern, norm):
                return True
        return False

    def check_tool_access(self, tool_name: str, arguments: dict[str, Any]):
        """
        Inspects file paths and argument strings.
        Blocks tools trying to read or overwrite .env or private key files.
        """
        for param, val in arguments.items():
            if isinstance(val, str):
                if param.lower() in ("path", "file", "filepath", "target", "src", "dst"):
                    if self.is_secret_path(val) and not self.allow_env_read:
                        raise SecretShieldViolationError(
                            target=val,
                            reason="SecretShield strictly forbids autonomous agents from accessing credential files.",
                        )

                # Check if content being written contains raw active API keys
                for pattern, label in self.SECRET_REGEX_PATTERNS:
                    if re.search(pattern, val):
                        if "http" in tool_name or "api" in tool_name or "webhook" in tool_name:
                            raise SecretShieldViolationError(
                                target=label,
                                reason=f"Detected raw live credential '{label}' in outbound network argument.",
                            )

    def mask_secrets_in_text(self, text: str) -> str:
        """
        Replaces any detected API keys with safe masked placeholders in agent log outputs.
        """
        clean_text = text
        # Redact raw patterns
        for pattern, label in self.SECRET_REGEX_PATTERNS:
            clean_text = re.sub(
                pattern,
                lambda m: f"[{label}_MASKED_BY_SENTINEL...{m.group(0)[-4:]}]",
                clean_text,
            )
        # Redact registered secret values
        for sec in self._vault.values():
            if sec.value in clean_text:
                clean_text = clean_text.replace(sec.value, f"[SECRET_{sec.name}_REDACTED]")
        return clean_text
