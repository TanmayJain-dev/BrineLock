"""
BrineLock DNS-Rebinding-Safe Pinned HTTP Egress Executor.

Eliminates TOCTOU DNS-rebinding SSRF (e.g., Open WebUI CVE-2025-65958,
mcp-fetch-server CVE-2026-141591, @kazuph/mcp-fetch CVE-2026-80347):
  1. Validates URL lexically via NetworkGuard (scheme, userinfo, CRLF, allowlist).
  2. Performs ONE DNS resolution via socket.getaddrinfo (or injectable resolver).
  3. Validates EVERY resolved IPv4/IPv6 address (including IPv4-mapped IPv6 ::ffff:,
     loopback, RFC1918, link-local, CGNAT 100.64.0.0/10, cloud IMDS, multicast, reserved).
  4. Connects the TCP/TLS socket directly to the validated pinned IP while preserving
     TLS SNI (server_hostname) and the HTTP Host header — zero second DNS lookup.
  5. Re-validates every HTTP 3xx redirect hop (and strips Authorization on host change).
  6. Enforces strict timeout and max_response_bytes caps.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

from brinelock.core.secret_shield import SecretShield
from brinelock.shadow.network_guard import EgressDomainBlockedError, NetworkGuard

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_AWS_IMDS_V6 = ipaddress.ip_address("fd00:ec2::254")
_BLOCKED_HOST_SUFFIXES = (".localhost", ".internal", ".local", ".home.arpa")
_BLOCKED_EXACT_HOSTS = frozenset({
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
})

ResolverFn = Callable[[str, int], list[str]]


class DnsRebindingBlockedError(EgressDomainBlockedError):
    """Raised when a hostname resolves to a private, loopback, or cloud-metadata IP."""


class RedirectBlockedError(EgressDomainBlockedError):
    """Raised when an HTTP 3xx redirect targets a blocked host or exceeds hop limit."""


class ResponseTooLargeError(ValueError):
    """Raised when an outbound HTTP response exceeds max_response_bytes."""


@dataclass
class PinnedHttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    final_url: str
    pinned_ip: str
    redirect_hops: int = 0


def is_ip_blocked(raw_ip: str) -> bool:
    """Return True if raw_ip (IPv4, IPv6, or IPv4-mapped IPv6) is non-public/unsafe."""
    cleaned = raw_ip.strip().strip("[]")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        try:
            addr = ipaddress.IPv4Address(socket.inet_aton(cleaned))
        except OSError:
            return True

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True

    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr == _AWS_IMDS_V6:
        return True

    return False


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip = sockaddr[0]
        if ip not in ips:
            ips.append(ip)
    return ips


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, pinned_ip: str, port: int, timeout: float = 10.0) -> None:
        super().__init__(host=pinned_ip, port=port, timeout=timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects TCP socket to pinned_ip while performing TLS SNI + cert check against sni_hostname."""

    def __init__(
        self,
        pinned_ip: str,
        sni_hostname: str,
        port: int,
        timeout: float = 10.0,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        ctx = context or ssl.create_default_context()
        super().__init__(host=pinned_ip, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


class PinnedEgressExecutor:
    """
    Production-ready outbound HTTP/HTTPS executor with single-resolution DNS pinning,
    SSRF/metadata blocking, SecretShield header injection, and redirect hop re-validation.
    """

    def __init__(
        self,
        network_guard: Optional[NetworkGuard] = None,
        secret_shield: Optional[SecretShield] = None,
        resolver: Optional[ResolverFn] = None,
        transport: Optional[Callable[..., tuple[int, dict[str, str], bytes]]] = None,
        timeout_seconds: float = 10.0,
        max_redirects: int = 3,
        max_response_bytes: int = 5 * 1024 * 1024,
        block_private_ips: bool = True,
    ) -> None:
        self.network_guard = network_guard or NetworkGuard(allowed_domains=["*"])
        self.secret_shield = secret_shield
        self._resolver: ResolverFn = resolver or _default_resolver
        self._transport = transport
        self.timeout_seconds = timeout_seconds
        self.max_redirects = max_redirects
        self.max_response_bytes = max_response_bytes
        self.block_private_ips = block_private_ips

    def resolve_and_validate(self, url: str) -> tuple[str, int, str, str]:
        """
        Validate URL via NetworkGuard and perform single-shot DNS resolution.
        Returns (scheme, port, hostname, pinned_ip).
        """
        # 1. Lexical validation via NetworkGuard (scheme, userinfo, CRLF, domain allowlist)
        self.network_guard.validate_and_preview("GET", url)

        parsed = urlparse(url.strip())
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)

        if not hostname:
            raise EgressDomainBlockedError(url, self.network_guard.allowed_domains, "Missing hostname")

        # Explicitly check *.localhost / .internal / metadata hostnames unless exact-allowlisted
        exact_allow = {d.lower().rstrip(".") for d in self.network_guard.allowed_domains}
        if self.block_private_ips and hostname not in exact_allow:
            if hostname in _BLOCKED_EXACT_HOSTS or any(hostname.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
                raise DnsRebindingBlockedError(
                    hostname,
                    self.network_guard.allowed_domains,
                    "Blocked internal/localhost/metadata hostname",
                )

        # 2. Single DNS resolution (or direct IP literal parsing)
        try:
            ipaddress.ip_address(hostname.strip("[]"))
            resolved_ips = [hostname.strip("[]")]
        except ValueError:
            try:
                resolved_ips = self._resolver(hostname, port)
            except OSError as exc:
                raise EgressDomainBlockedError(
                    hostname,
                    self.network_guard.allowed_domains,
                    f"DNS resolution failed: {exc}",
                ) from exc

        if not resolved_ips:
            raise EgressDomainBlockedError(
                hostname,
                self.network_guard.allowed_domains,
                "DNS returned zero addresses",
            )

        # 3. Validate EVERY resolved IP (blocks dual-A-record / DNS-rebinding tricks even on allowlisted domains!)
        # Only exempt if the developer explicitly allowlisted the literal private IP or exact 'localhost'.
        explicit_local_ok = hostname in ("localhost", "127.0.0.1", "::1") and hostname in exact_allow
        if self.block_private_ips and not explicit_local_ok:
            for ip in resolved_ips:
                if ip not in exact_allow and is_ip_blocked(ip):
                    raise DnsRebindingBlockedError(
                        f"{hostname} -> {ip}",
                        self.network_guard.allowed_domains,
                        f"DNS rebinding / SSRF blocked: resolved IP '{ip}' is private, loopback, or cloud metadata",
                    )

        return scheme, port, hostname, resolved_ips[0]

    def _send_pinned(
        self,
        method: str,
        scheme: str,
        port: int,
        hostname: str,
        pinned_ip: str,
        path_and_query: str,
        headers: dict[str, str],
        body: Optional[bytes],
    ) -> tuple[int, dict[str, str], bytes]:
        if self._transport is not None:
            return self._transport(
                method=method,
                scheme=scheme,
                port=port,
                hostname=hostname,
                pinned_ip=pinned_ip,
                path=path_and_query,
                headers=headers,
                body=body,
            )

        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(pinned_ip, hostname, port, timeout=self.timeout_seconds)
        else:
            conn = _PinnedHTTPConnection(pinned_ip, port, timeout=self.timeout_seconds)

        req_headers = dict(headers)
        host_header = hostname if (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else f"{hostname}:{port}"
        req_headers.setdefault("Host", host_header)
        req_headers.setdefault("Connection", "close")

        try:
            conn.request(method.upper(), path_and_query or "/", body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read(self.max_response_bytes + 1)
            if len(raw) > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Response exceeded max_response_bytes ({self.max_response_bytes:,} bytes)."
                )
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[dict[str, str]] = None,
        body: Optional[bytes | str] = None,
    ) -> PinnedHttpResponse:
        """
        Execute an HTTP(S) request with pinned DNS, SecretShield header injection,
        and strict per-hop redirect validation.
        """
        current_url = url
        current_method = method.upper()
        req_headers = dict(headers or {})
        raw_body: Optional[bytes] = body.encode("utf-8") if isinstance(body, str) else body

        for hop in range(self.max_redirects + 1):
            scheme, port, hostname, pinned_ip = self.resolve_and_validate(current_url)

            # Resolve {{SECRET:...}} headers strictly for this verified destination URL
            effective_headers = (
                self.secret_shield.resolve_headers(req_headers, current_url)
                if self.secret_shield is not None
                else dict(req_headers)
            )

            parsed = urlparse(current_url)
            path_and_query = parsed.path or "/"
            if parsed.query:
                path_and_query = f"{path_and_query}?{parsed.query}"

            status, resp_headers, resp_body = self._send_pinned(
                method=current_method,
                scheme=scheme,
                port=port,
                hostname=hostname,
                pinned_ip=pinned_ip,
                path_and_query=path_and_query,
                headers=effective_headers,
                body=raw_body,
            )

            if len(resp_body) > self.max_response_bytes:
                raise ResponseTooLargeError(
                    f"Response exceeded max_response_bytes ({self.max_response_bytes:,} bytes)."
                )

            if status in (301, 302, 303, 307, 308):
                location = resp_headers.get("location")
                if not location:
                    return PinnedHttpResponse(status, resp_headers, resp_body, current_url, pinned_ip, hop)
                if hop >= self.max_redirects:
                    raise RedirectBlockedError(
                        location,
                        self.network_guard.allowed_domains,
                        f"Exceeded maximum redirect hops ({self.max_redirects})",
                    )
                next_url = urljoin(current_url, location)
                next_host = (urlparse(next_url).hostname or "").lower().rstrip(".")
                # Strip Authorization / Cookie headers on cross-host redirect to prevent credential leak
                if next_host != hostname:
                    req_headers = {
                        k: v
                        for k, v in req_headers.items()
                        if k.lower() not in ("authorization", "cookie", "proxy-authorization", "x-api-key", "api-key")
                    }
                if status == 303 or (status in (301, 302) and current_method == "POST"):
                    current_method = "GET"
                    raw_body = None
                current_url = next_url
                continue

            return PinnedHttpResponse(
                status=status,
                headers=resp_headers,
                body=resp_body,
                final_url=current_url,
                pinned_ip=pinned_ip,
                redirect_hops=hop,
            )

        raise RedirectBlockedError(current_url, self.network_guard.allowed_domains, "Redirect loop aborted")
