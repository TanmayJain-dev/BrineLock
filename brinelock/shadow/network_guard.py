"""
BrineLock: Hardened Egress Network Guard & Outbound HTTP Proxy

Enforces strict scheme & domain allowlists, blocks URL userinfo spoofing (e.g.
https://allowed.com:443@evil.com), blocks SSRF to loopback/RFC1918/cloud-metadata
IPs, validates JSON payload schemas, resolves Secret-Blind Handles safely, and
supports deterministic VCR dry-run cassettes.
"""

from __future__ import annotations
import ipaddress
import socket
import re
from dataclasses import dataclass, asdict
from typing import Any, Optional
from urllib.parse import urlparse

from brinelock.core.exceptions import SentinelError
from brinelock.core.secret_shield import SecretShield


class EgressSecurityError(SentinelError):
    """Base class for outbound network security violations."""
    pass


class EgressDomainBlockedError(EgressSecurityError):
    """Raised when an agent attempts an HTTP connection to an unapproved or unsafe destination."""
    def __init__(self, domain: str, allowed_domains: list[str], reason: str = ""):
        detail = f" ({reason})" if reason else ""
        super().__init__(
            f"Egress Blocked: Outbound connection to '{domain}' is not permitted{detail}. "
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
    Outbound network policy gate and dry-run VCR engine with SSRF & Secret-Blind Handle protection.
    """

    DEFAULT_SENSITIVE_PATTERNS = [
        r"(?i)authorization",
        r"(?i)api[_-]?key",
        r"(?i)secret",
        r"(?i)token",
        r"(?i)password",
        r"(?i)cookie",
    ]

    BLOCKED_METADATA_HOSTS = {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
        "fd00:ec2::254",
    }

    def __init__(
        self,
        allowed_domains: Optional[list[str]] = None,
        secret_shield: Optional[SecretShield] = None,
        block_private_ips: bool = True,
    ):
        self.allowed_domains = [d.lower().strip() for d in (allowed_domains or ["*"])]
        self.secret_shield = secret_shield or SecretShield()
        self.block_private_ips = block_private_ips
        self._schemas: dict[str, dict[str, Any]] = {}
        self._cassettes: dict[str, dict[str, Any]] = {}

    def set_allowed_domains(self, domains: list[str]):
        self.allowed_domains = [d.lower().strip() for d in domains]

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
                if any(re.search(pat, str(k)) for pat in self.DEFAULT_SENSITIVE_PATTERNS):
                    clean[k] = "****** [REDACTED BY SENTINEL]"
                else:
                    clean[k] = self._sanitize(v)
            return clean
        elif isinstance(data, list):
            return [self._sanitize(item) for item in data]
        return data

    @classmethod
    def _is_private_or_metadata_host(cls, host: str) -> bool:
        h = host.strip().lower().rstrip(".")
        if not h:
            return True
        if h in cls.BLOCKED_METADATA_HOSTS or h.endswith(".localhost") or h.endswith(".internal"):
            return True
        # Catch standard IP literals, decimal, hex (0x7f.0.0.1), octal (0177.0.0.1), and short IPv4 (127.1)
        ip = None
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            if h.isdigit():
                try:
                    ip = ipaddress.ip_address(int(h))
                except ValueError:
                    ip = None
            if ip is None:
                try:
                    ip = ipaddress.IPv4Address(socket.inet_aton(h))
                except OSError:
                    ip = None

        if ip is not None:
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            ):
                return True
            if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
                return True
        return False

    def _is_domain_permitted(self, domain: str) -> bool:
        host = domain.strip().lower().rstrip(".")
        if not host:
            return False
        if "*" in self.allowed_domains:
            return True
        for pattern in self.allowed_domains:
            pat = pattern.strip().lower().rstrip(".")
            if pat.startswith("*."):
                suffix = pat[2:]
                if host == suffix or host.endswith("." + suffix):
                    return True
            elif host == pat:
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
        if not isinstance(url, str) or "\x00" in url or "\r" in url or "\n" in url:
            raise EgressDomainBlockedError(str(url), self.allowed_domains, "Malformed URL or CRLF/null injection")

        parsed = urlparse(url.strip())
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise EgressDomainBlockedError(url, self.allowed_domains, f"Disallowed URL scheme '{scheme}'")

        # Block URL userinfo spoofing (e.g., https://api.stripe.com:443@evil.com)
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
            raise EgressDomainBlockedError(parsed.netloc or url, self.allowed_domains, "URL userinfo credentials are forbidden")

        # Always use parsed.hostname (lowercased, port-stripped, IPv6-bracket-stripped)
        domain = (parsed.hostname or "").lower().rstrip(".")
        if not domain:
            raise EgressDomainBlockedError(url, self.allowed_domains, "Missing hostname")

        # Block SSRF to loopback, RFC1918 private networks, and cloud metadata endpoints
        if self.block_private_ips and self._is_private_or_metadata_host(domain):
            # Allow only if explicitly allowlisted by exact host (never via wildcard "*")
            if domain not in self.allowed_domains:
                raise EgressDomainBlockedError(domain, self.allowed_domains, "SSRF to private/loopback/metadata host blocked")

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
            raw_headers = self.secret_shield.resolve_headers(raw_headers, url)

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
