"""
Agent-Sentinel: SecretShield (Zero-Config Credential & Environment Protection)

Automatically prevents autonomous agents from reading, overwriting, or exfiltrating
developer environment secrets (.env files, SSH keys, AWS credentials, and API keys).
"""

from __future__ import annotations
import os
import re
from typing import Any, Optional

from agent_sentinel.core.exceptions import SentinelError


class SecretShieldViolationError(SentinelError):
    """Raised when an agent attempts unauthorized access to protected credentials or .env files."""
    def __init__(self, target: str, reason: str):
        super().__init__(f"SecretShield Blocked: Unauthorized access to '{target}'. {reason}")
        self.target = target
        self.reason = reason


class SecretShield:
    """
    Automatic secret detector and file protector for developer workspaces.
    """

    # Protected file patterns (e.g. .env, private keys, cloud credentials)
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

    # Live API key heuristics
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
                # Check path references
                if param.lower() in ("path", "file", "filepath", "target", "src", "dst"):
                    if self.is_secret_path(val) and not self.allow_env_read:
                        raise SecretShieldViolationError(
                            target=val,
                            reason="SecretShield strictly forbids autonomous agents from accessing credential files.",
                        )

                # Check if content being written contains raw active API keys
                for pattern, label in self.SECRET_REGEX_PATTERNS:
                    if re.search(pattern, val):
                        # If tool is sending external HTTP request or writing to disk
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
        for pattern, label in self.SECRET_REGEX_PATTERNS:
            clean_text = re.sub(
                pattern,
                lambda m: f"[{label}_MASKED_BY_SENTINEL...{m.group(0)[-4:]}]",
                clean_text,
            )
        return clean_text
