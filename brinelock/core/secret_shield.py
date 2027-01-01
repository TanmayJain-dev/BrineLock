"""
BrineLock: Hardened SecretShield & Secret-Blind Handles

Prevents autonomous agents from reading or leaking credentials (.env files, SSH keys, API keys).
Implements the Secret-Blind Handle pattern: the model sees only opaque placeholders like
`{{SECRET:stripe_live}}`, which are resolved at the network layer only for verified allowlisted hosts.
"""

from __future__ import annotations
import base64
import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import unquote, urlparse

from brinelock.core.exceptions import SentinelError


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
        r"(?i)(^|[/\\])\.env(\.[a-z0-9_.\-]+)?$",
        r"(?i)(^|[/\\])id_rsa(\.pub)?$",
        r"(?i)(^|[/\\])id_ed25519(\.pub)?$",
        r"(?i).*\.pem$",
        r"(?i).*\.key$",
        r"(?i).*\.p12$",
        r"(?i).*\.pfx$",
        r"(?i)credentials\.json$",
        r"(?i)service[-_]?account.*\.json$",
        r"(?i)\.aws[/\\]credentials$",
        r"(?i)\.git-credentials$",
        r"(?i)\.netrc$",
        r"(?i)\.npmrc$",
        r"(?i)\.pypirc$",
        r"(?i)kube[/\\]config$",
    ]

    SECRET_REGEX_PATTERNS = [
        (r"sk-proj-[A-Za-z0-9_\-]{20,}", "OPENAI_PROJECT_KEY"),
        (r"sk-ant-[A-Za-z0-9_\-]{32,}", "ANTHROPIC_API_KEY"),
        (r"sk-[A-Za-z0-9]{24,}", "OPENAI_API_KEY"),
        (r"sk_live_[A-Za-z0-9]{24,}", "STRIPE_LIVE_KEY"),
        (r"ghp_[A-Za-z0-9]{36,}", "GITHUB_TOKEN"),
        (r"github_pat_[A-Za-z0-9_]{22,}", "GITHUB_FINE_GRAINED_PAT"),
        (r"AKIA[0-9A-Z]{16}", "AWS_ACCESS_KEY_ID"),
        (r"AIza[0-9A-Za-z_\-]{35}", "GOOGLE_API_KEY"),
        (r"xox[baprs]-[0-9A-Za-z\-]{10,}", "SLACK_TOKEN"),
        (r"(?:brinelock|sentinel)_live_[A-Za-z0-9]{16,}", "BRINELOCK_LIVE_KEY"),
        (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "PRIVATE_KEY"),
    ]

    _PATH_PARAM_HINTS = (
        "path", "file", "filepath", "file_path", "filename",
        "target", "src", "dst", "dest", "destination", "source", "uri", "dir",
    )

    _OUTBOUND_TOOL_HINTS = (
        "http", "api", "webhook", "fetch", "curl", "request",
        "slack", "email", "mail", "send", "post", "upload", "notify", "message",
    )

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
        slots = [s.lower() for s in (allowed_slots or ["headers.authorization"])]
        self._vault[name] = RegisteredSecret(
            name=name,
            value=value,
            allowed_hosts=[h.lower().strip().rstrip(".") for h in allowed_hosts],
            allowed_slots=slots,
        )
        return f"{{{{SECRET:{name}}}}}"

    def get_handle(self, name: str) -> str:
        return f"{{{{SECRET:{name}}}}}"

    def resolve_headers(self, headers: dict[str, str], destination_url: str) -> dict[str, str]:
        """
        Substitutes {{SECRET:name}} placeholders in headers ONLY for verified allowlisted domains.
        Blocks URL userinfo spoofing (e.g. https://api.stripe.com:443@evil.com) and non-HTTP schemes.
        """
        parsed = urlparse(destination_url.strip())
        if (parsed.scheme or "").lower() not in ("http", "https"):
            raise SecretShieldViolationError(
                target=destination_url,
                reason=f"Refusing to resolve secrets for non-HTTP(S) scheme '{parsed.scheme}'.",
            )
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
            raise SecretShieldViolationError(
                target=destination_url,
                reason="Refusing to resolve secrets for URL containing userinfo credentials.",
            )
        dest_host = (parsed.hostname or "").lower().rstrip(".")

        resolved = dict(headers)
        for header_key, header_val in list(resolved.items()):
            slot_id = f"headers.{header_key.lower()}"
            matches = re.findall(r"\{\{SECRET:([A-Za-z0-9_]+)\}\}", str(header_val))
            for secret_name in matches:
                sec = self._vault.get(secret_name)
                if not sec:
                    continue

                host_ok = dest_host in sec.allowed_hosts or any(
                    h == "*" or (h.startswith("*.") and (dest_host == h[2:] or dest_host.endswith("." + h[2:])))
                    for h in sec.allowed_hosts
                )
                if not dest_host or not host_ok:
                    raise SecretShieldViolationError(
                        target=secret_name,
                        reason=f"Destination domain '{dest_host}' is not in allowed hosts {sec.allowed_hosts}",
                    )

                if slot_id not in sec.allowed_slots and "headers.*" not in sec.allowed_slots:
                    raise SecretShieldViolationError(
                        target=secret_name,
                        reason=f"Header slot '{header_key}' is not in permitted slots {sec.allowed_slots}",
                    )

                resolved[header_key] = resolved[header_key].replace(f"{{{{SECRET:{secret_name}}}}}", sec.value)

        return resolved

    @staticmethod
    def _decode_fixed_point(value: str, max_passes: int = 5) -> str:
        cur = value
        for _ in range(max_passes):
            nxt = unquote(cur)
            if nxt == cur:
                break
            cur = nxt
        return cur

    def is_secret_path(self, path: str) -> bool:
        if not isinstance(path, str):
            return False
        if "\x00" in path:
            return True
        decoded = self._decode_fixed_point(path).replace("\\", "/")
        norm = os.path.normpath(decoded).replace("\\", "/")
        base = os.path.basename(norm)
        for pattern in self.PROTECTED_FILE_PATTERNS:
            if re.search(pattern, base) or re.search(pattern, norm) or re.search(pattern, decoded):
                return True
        return False

    def _walk_values(self, obj: Any, parent_key: str = ""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                yield from self._walk_values(v, str(k))
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                yield from self._walk_values(item, parent_key)
        elif isinstance(obj, str):
            yield parent_key, obj

    def check_tool_access(self, tool_name: str, arguments: dict[str, Any]):
        """
        Recursively inspects nested dicts/lists and argument strings.
        Blocks tools trying to access credential files or exfiltrate raw/encoded secrets.
        """
        t_low = tool_name.lower()
        is_outbound = any(h in t_low for h in self._OUTBOUND_TOOL_HINTS)

        for param, val in self._walk_values(arguments):
            p_low = param.lower()
            if any(h in p_low for h in self._PATH_PARAM_HINTS) or self.is_secret_path(val):
                if self.is_secret_path(val) and not self.allow_env_read:
                    raise SecretShieldViolationError(
                        target=val,
                        reason="SecretShield strictly forbids autonomous agents from accessing credential files.",
                    )

            # Check raw secret patterns and registered vault secrets (including Base64-encoded leaks)
            if is_outbound:
                for pattern, label in self.SECRET_REGEX_PATTERNS:
                    if re.search(pattern, val):
                        raise SecretShieldViolationError(
                            target=label,
                            reason=f"Detected raw live credential '{label}' in outbound argument '{param}'.",
                        )
                for sec in self._vault.values():
                    if not sec.value:
                        continue
                    b64_val = base64.b64encode(sec.value.encode("utf-8")).decode("ascii")
                    if sec.value in val or (len(sec.value) >= 8 and b64_val in val):
                        raise SecretShieldViolationError(
                            target=sec.name,
                            reason=f"Detected vault secret '{sec.name}' (raw or encoded) in outbound argument '{param}'.",
                        )

    def mask_secrets_in_text(self, text: str) -> str:
        """
        Replaces any detected API keys and registered vault secrets (raw or Base64) with safe placeholders.
        """
        clean_text = text
        for pattern, label in self.SECRET_REGEX_PATTERNS:
            clean_text = re.sub(
                pattern,
                lambda m: f"[{label}_MASKED_BY_SENTINEL...{m.group(0)[-4:]}]",
                clean_text,
            )
        for sec in self._vault.values():
            if not sec.value:
                continue
            if sec.value in clean_text:
                clean_text = clean_text.replace(sec.value, f"[SECRET_{sec.name}_REDACTED]")
            b64_val = base64.b64encode(sec.value.encode("utf-8")).decode("ascii")
            if len(sec.value) >= 8 and b64_val in clean_text:
                clean_text = clean_text.replace(b64_val, f"[SECRET_{sec.name}_B64_REDACTED]")
        return clean_text
