"""
Agent-Sentinel: Egress Network Guard & Outbound HTTP Proxy

Enforces strict domain allowlists, OpenAPI/JSON payload schema validation,
credential sanitization, Secret-Blind Handle substitution, and deterministic VCR cassettes.
Prevents data exfiltration and unauthorized external webhook triggers.
"""

from __future__ import annotations
import json
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Optional
from urllib.parse import urlparse

from agent_sentinel.core.exceptions import SentinelError
from agent_sentinel.core.secret_shield import SecretShield


class EgressSecurityError(SentinelError):
    """Base class for outbound network security violations."""
    pass


class EgressDomainBlockedError(EgressSecurityError):
    """Raised when an agent attempts an HTTP connection to an unapproved domain."""
    def __init__(self, domain: str, allowed_domains: list[str]):
        super().__init__(
            f"Egress Blocked: Outbound connection to '{domain}' is not permitted. "
            f"Allowed domains: {allowed_domains}"
        )
        self.domain = domain
        self.allowed_domains = allowed_domains


class PayloadSchemaValidationError(EgressSecurityError):
    """Raised when an outbound API request violates its expected schema."""
    pass


@dataclass
class NetworkPreview:
    url: str
    domain: str
    method: str
    sanitized_headers: dict[str, str]
    sanitized_payload: Any
    is_domain_allowed: bool
    is_dry_run: bool
    mock_response: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class NetworkGuard:
    """
    Outbound network policy gate and dry-run VCR engine with Secret-Blind Handle support.
    """

    DEFAULT_SENSITIVE_PATTERNS = [
        r"(?i)authorization",
        r"(?i)api[_-]?key",
        r"(?i)secret",
        r"(?i)token",
        r"(?i)password",
    ]

    def __init__(
        self,
        allowed_domains: Optional[list[str]] = None,
        secret_shield: Optional[SecretShield] = None,
    ):
        self.allowed_domains = allowed_domains or ["*"]
        self.secret_shield = secret_shield or SecretShield()
        self._schemas: dict[str, dict[str, Any]] = {}
        self._cassettes: dict[str, dict[str, Any]] = {}

    def set_allowed_domains(self, domains: list[str]):
        self.allowed_domains = domains

    def register_schema(self, endpoint_pattern: str, schema: dict[str, Any]):
        """Registers expected JSON payload schema requirements for an endpoint regex."""
        self._schemas[endpoint_pattern] = schema

    def record_cassette(self, method: str, url: str, response_data: dict[str, Any]):
        """Records a mock response cassette for deterministic dry-run replay."""
        key = f"{method.upper()}:{url}"
        self._cassettes[key] = response_data

    def _sanitize(self, data: Any) -> Any:
        if isinstance(data, dict):
            clean = {}
            for k, v in data.items():
                if any(re.search(pat, k) for pat in self.DEFAULT_SENSITIVE_PATTERNS):
                    clean[k] = "****** [REDACTED BY SENTINEL]"
                else:
                    clean[k] = self._sanitize(v)
            return clean
        elif isinstance(data, list):
            return [self._sanitize(item) for item in data]
        return data

    def _is_domain_permitted(self, domain: str) -> bool:
        if "*" in self.allowed_domains:
            return True
        for pattern in self.allowed_domains:
            if pattern.startswith("*."):
                suffix = pattern[2:]
                if domain == suffix or domain.endswith("." + suffix):
                    return True
            elif domain == pattern:
                return True
        return False

    def validate_and_preview(
        self,
        method: str,
        url: str,
        headers: Optional[dict[str, str]] = None,
        payload: Optional[Any] = None,
        is_dry_run: bool = True,
    ) -> NetworkPreview:
        parsed = urlparse(url)
        domain = parsed.netloc.split(":")[0]

        # 1. Egress Domain Check
        if not self._is_domain_permitted(domain):
            raise EgressDomainBlockedError(domain, self.allowed_domains)

        # 2. Schema Validation (if registered)
        for ep_pattern, schema in self._schemas.items():
            if re.search(ep_pattern, url) and isinstance(payload, dict):
                required_fields = schema.get("required", [])
                for req in required_fields:
                    if req not in payload:
                        raise PayloadSchemaValidationError(
                            f"Outbound payload to '{url}' missing required parameter '{req}'"
                        )

        # 3. Resolve Secret-Blind Handles in headers if present
        raw_headers = dict(headers or {})
        if self.secret_shield:
            try:
                # Attempts handle resolution if handles exist; verifies destination host
                raw_headers = self.secret_shield.resolve_headers(raw_headers, url)
            except Exception as e:
                raise e

        # 4. Sanitize Headers and Payload for preview
        sanitized_headers = self._sanitize(raw_headers)
        sanitized_payload = self._sanitize(payload or {})

        # 5. Check VCR cassette replay
        cassette_key = f"{method.upper()}:{url}"
        mock_resp = self._cassettes.get(cassette_key, {
            "status": "mocked",
            "code": 200,
            "message": "Sentinel virtual network dry-run response",
        })

        return NetworkPreview(
            url=url,
            domain=domain,
            method=method.upper(),
            sanitized_headers=sanitized_headers,
            sanitized_payload=sanitized_payload,
            is_domain_allowed=True,
            is_dry_run=is_dry_run,
            mock_response=mock_resp,
        )
