"""
BrineLock Web Security Utilities:
- Persistent tenant-isolated capability secret derivation (HMAC-SHA256)
- Sliding-window rate limiter (in-memory + optional Upstash Redis REST backend)
- CSRF Origin / Sec-Fetch-Site / Referer validation for cookie-authenticated mutations
- Security headers (HSTS, CSP, Permissions-Policy, X-Request-ID)
- Structured single-line JSON request logging (never logs secrets, headers, or bodies)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from typing import Optional


CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://tjstats.vercel.app; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' data: https: blob:; "
    "connect-src 'self' https://tjstats.vercel.app; "
    "worker-src 'self' blob:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self' https://accounts.google.com"
)


def load_capability_master_secret(explicit_hex: Optional[str] = None) -> tuple[bytes, str]:
    """Load 32-byte master capability secret from BRINELOCK_CAPABILITY_SECRET (fail loud if malformed or required)."""
    raw = (explicit_hex if explicit_hex is not None else os.environ.get("BRINELOCK_CAPABILITY_SECRET", "")).strip()
    if raw:
        if len(raw) == 64:
            try:
                return bytes.fromhex(raw), "env_configured"
            except ValueError as exc:
                raise ValueError("BRINELOCK_CAPABILITY_SECRET must be a valid 64-character hex string") from exc
        raise ValueError("BRINELOCK_CAPABILITY_SECRET must be exactly 64 hex characters (32 bytes)")

    if os.environ.get("BRINELOCK_REQUIRE_PERSISTENT_KEY") == "1":
        # Wait: fall back to BRINELOCK_PCRE_SIGNING_KEY domain-separated derivation if only one persistent secret is set
        pcre_hex = os.environ.get("BRINELOCK_PCRE_SIGNING_KEY", "").strip()
        if len(pcre_hex) == 64:
            try:
                derived = hmac.new(bytes.fromhex(pcre_hex), b"brinelock:capability-master:v1", hashlib.sha256).digest()
                return derived, "derived_from_signing_key"
            except ValueError as exc:
                raise ValueError("BRINELOCK_PCRE_SIGNING_KEY must be valid 64-char hex") from exc
        raise RuntimeError(
            "BRINELOCK_CAPABILITY_SECRET is required when BRINELOCK_REQUIRE_PERSISTENT_KEY=1"
        )

    return os.urandom(32), "ephemeral"


def derive_tenant_secret(master_secret: bytes, user_id: int) -> bytes:
    """Derive a deterministic, tenant-isolated 32-byte root capability secret for user_id."""
    return hmac.new(master_secret, f"brinelock:tenant-capability:{user_id}".encode("utf-8"), hashlib.sha256).digest()


class SlidingWindowRateLimiter:
    """Per-key sliding-window rate limiter with optional Upstash Redis REST backing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}
        self._upstash_url = os.environ.get("UPSTASH_REDIS_REST_URL", "").strip().rstrip("/")
        self._upstash_token = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "").strip()

    def _check_upstash(self, key: str, limit: int, window_seconds: int) -> Optional[tuple[bool, int]]:
        if not (self._upstash_url and self._upstash_token):
            return None
        try:
            now_bucket = int(time.time() // window_seconds)
            rkey = f"bl:rl:{key}:{now_bucket}"
            url = f"{self._upstash_url}/pipeline"
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                return None
            # Pipeline INCR + EXPIRE via Upstash REST API
            body = json.dumps([["INCR", rkey], ["EXPIRE", rkey, window_seconds + 5]]).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={
                    "Authorization": f"Bearer {self._upstash_token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            # Upstash URL scheme validated to http/https above.
            with urllib.request.urlopen(req, timeout=1.5) as resp:  # nosec B310
                data = json.loads(resp.read().decode("utf-8"))
            count = int(data[0]["result"])
            if count > limit:
                retry_after = max(1, window_seconds - (int(time.time()) % window_seconds))
                return False, retry_after
            return True, 0
        except Exception:
            # Fail open on Upstash outage so limiter downtime never takes down the gateway
            return None

    def check(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        remote = self._check_upstash(key, limit, window_seconds)
        if remote is not None:
            return remote

        now = time.time()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._hits.get(key)
            if dq is None:
                dq = deque()
                self._hits[key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(window_seconds - (now - dq[0])))
                return False, retry_after
            dq.append(now)
            # Opportunistic bound on map size
            if len(self._hits) > 5000:
                stale = [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]
                for k in stale[:1000]:
                    self._hits.pop(k, None)
            return True, 0


def check_csrf_origin(request) -> Optional[str]:
    """Return error reason if a state-changing cookie-authenticated request looks cross-site, else None."""
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None
    has_cookie = bool(request.cookies.get("brinelock_session") or request.cookies.get("sentinel_session"))
    has_bearer = (request.headers.get("authorization") or "").startswith("Bearer ")
    if not has_cookie or has_bearer or request.url.path.startswith("/api/webhooks/"):
        return None

    sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch in ("cross-site", "same-site"):
        return "Cross-site request blocked (CSRF protection)."

    req_host = (
        (request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc or "")
        .split(",")[0]
        .strip()
        .lower()
    )
    allowed_origins = {
        o.strip().lower() for o in os.environ.get("BRINELOCK_ALLOWED_ORIGINS", "").split(",") if o.strip()
    }
    origin = (request.headers.get("origin") or "").strip()
    referer = (request.headers.get("referer") or "").strip()

    if origin:
        if origin.lower() == "null":
            return "Invalid Origin header (CSRF protection)."
        parsed_origin = urllib.parse.urlparse(origin)
        origin_host = (parsed_origin.netloc or "").lower()
        if parsed_origin.scheme not in ("http", "https") or not origin_host:
            return "Malformed Origin header (CSRF protection)."
        if origin.lower() not in allowed_origins and origin_host != req_host:
            return "Origin mismatch blocked (CSRF protection)."
        return None

    if referer:
        parsed_ref = urllib.parse.urlparse(referer)
        ref_host = (parsed_ref.netloc or "").lower()
        if parsed_ref.scheme not in ("http", "https") or not ref_host:
            return "Malformed Referer header (CSRF protection)."
        if ref_host != req_host:
            return "Referer mismatch blocked (CSRF protection)."
        return None

    if sec_fetch in ("same-origin", "none"):
        return None

    # Allow non-destructive logout without browser origin headers; fail closed on all other cookie mutations.
    if request.url.path == "/api/auth/logout":
        return None
    return "Missing Origin/Referer header on cookie-authenticated mutation (CSRF protection)."


def apply_security_headers(response, is_https: bool, request_id: str) -> None:
    response.headers["X-Request-ID"] = request_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", CSP_POLICY)
    response.headers.setdefault("X-XSS-Protection", "1; mode=block")
    if is_https:
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains; preload",
        )


def emit_request_log(
    method: str,
    path: str,
    status_code: int,
    latency_ms: float,
    request_id: str,
    client_ip: str = "",
) -> None:
    """Emit structured JSON access log to stdout without secrets, tokens, or payloads."""
    if os.environ.get("BRINELOCK_DISABLE_ACCESS_LOGS") == "1":
        return
    record = {
        "ts": round(time.time(), 3),
        "level": "INFO" if status_code < 500 else "ERROR",
        "event": "http_request",
        "request_id": request_id,
        "method": method,
        "path": path,
        "status": status_code,
        "latency_ms": round(latency_ms, 2),
        "client_ip": client_ip,
    }
    print(json.dumps(record, separators=(",", ":")), file=sys.stdout, flush=True)
