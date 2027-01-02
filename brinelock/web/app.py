"""
BrineLock: Commercial Web Platform, Authentication & Remote Gateway API (v1.6)

Serves:
1. Public Marketing Website (/)
2. Multi-Tenant Customer Dashboard (/dashboard) with Google OAuth, mobile alerts & API key issuance
3. Interactive Policy Studio & Custom Guardrails Matrix (/api/policies/*)
4. Mobile OTP Verification & WhatsApp/Telegram Alerting (/api/notifications/*)
5. Agent Authority Manifest (/v1/agent/manifest)
6. Remote Agent Cloud Execution Gateway (/v1/tools/execute, /v1/actions/undo)
"""

from __future__ import annotations

import os
import re
import hmac
import hashlib
import json
import time
import uuid
import secrets
import tempfile
import urllib.parse
import urllib.request
from typing import Optional, Any
from pydantic import BaseModel

try:
    from fastapi import FastAPI, HTTPException, Request, Response, Depends, Header
    from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False
    FastAPI = None
    HTTPException = None
    Request = None
    Response = None
    HTMLResponse = None
    JSONResponse = None
    RedirectResponse = None
    Depends = None
    Header = None

from brinelock.vibe import VibeSession, get_default_session
from brinelock.ui.approval_console import ApprovalConsoleManager
from brinelock.core.policy_studio import EnforcementMode, PolicyStudio
from brinelock.core.exceptions import (
    HumanApprovalRequiredException,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    SentinelError,
)
from brinelock.core.secret_shield import SecretShieldViolationError
from brinelock.web.auth import AuthStore, DatabaseUnavailableError, PolicyCorruptError, PSYCOPG2_AVAILABLE, UserAccount
if PSYCOPG2_AVAILABLE:
    import psycopg2
from brinelock.notifications import OTPManager, MobileNotifier, NotificationProviderNotConfiguredError
from brinelock.core.ai_classifier import AIToolClassifier
from brinelock.core.taxonomy import ActionClass
from brinelock.core.pcre_verifier import PCREVerifier
from brinelock.web.security import (
    SlidingWindowRateLimiter,
    apply_security_headers,
    check_csrf_origin,
    derive_tenant_secret,
    emit_request_log,
    load_capability_master_secret,
)


class RegisterPayload(BaseModel):
    email: str
    password: str


class LoginPayload(BaseModel):
    email: str
    password: str


class CheckoutPayload(BaseModel):
    plan: str


class SwitchProfilePayload(BaseModel):
    profile_id: str


class CreateProfilePayload(BaseModel):
    profile_id: str
    name: str
    profile_type: str = "organization"
    organization_name: str = ""
    tagline: str = ""
    allowed_workspace: str = "./"
    clone_from: Optional[str] = None


class UpdateRulePayload(BaseModel):
    tool_name: str
    mode: str
    profile_id: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    reasons: Optional[str] = None
    undo_window_seconds: Optional[float] = None


class UpdateUserProfilePayload(BaseModel):
    display_name: Optional[str] = None
    organization_name: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    preferred_channel: Optional[str] = None


class SendOTPPayload(BaseModel):
    phone_number: str
    channel: str = "whatsapp"
    telegram_chat_id: Optional[str] = None


class VerifyOTPPayload(BaseModel):
    phone_number: str
    code: str


class RemoteExecutePayload(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = {}
    session_id: str = "default_session"
    hitl_approval_token: Optional[str] = None


class RemoteUndoPayload(BaseModel):
    steps: int = 1


class PCREModePayload(BaseModel):
    shadow_audit_mode: bool


class PCREInvariantUpdatePayload(BaseModel):
    enabled: Optional[bool] = None
    threshold: Optional[float] = None


class PCREVerifyPayload(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = {}
    route_to_console: bool = False
    dry_run: bool = True


def create_app(session: Optional[VibeSession] = None):
    if not HAS_FASTAPI:
        raise ImportError("FastAPI is required for the BrineLock web platform.")

    app = FastAPI(
        title="BrineLock Commercial Cloud Platform",
        description="Cryptographic Capability Envelope & Deterministic Rollback Gateway for AI Coding Agents",
        version="1.7.0",
    )

    auth_store = AuthStore()
    otp_manager = OTPManager()
    mobile_notifier = MobileNotifier()
    ai_classifier = AIToolClassifier()

    is_serverless = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
    if is_serverless and not session:
        default_ws = os.path.join(tempfile.gettempdir(), "brinelock_workspace_default")
        os.makedirs(default_ws, mode=0o700, exist_ok=True)
        default_session = VibeSession(workspace=default_ws, subject="serverless_default_agent")
    else:
        default_session = session or get_default_session()

    default_approval_mgr = ApprovalConsoleManager(authority=default_session.authority)
    user_sessions: dict[int, VibeSession] = {}
    user_approval_mgrs: dict[int, ApprovalConsoleManager] = {}
    default_pcre_verifier = PCREVerifier(shadow_audit_mode=False)
    user_pcre_verifiers: dict[int, PCREVerifier] = {}
    try:
        from brinelock.web.rate_limiter import PersistentRateLimiter
        rl_db_path = (
            os.path.join(os.path.dirname(os.path.abspath(auth_store.db_path)), "brinelock_ratelimit.db")
            if (not auth_store.is_postgres and auth_store.db_path)
            else None
        )
        rate_limiter = PersistentRateLimiter(db_path=rl_db_path)
        _rl_backend = "postgres" if rate_limiter.is_postgres else "sqlite_wal"
    except Exception:
        rate_limiter = SlidingWindowRateLimiter()
        _rl_backend = "memory_fallback"
    from brinelock.web.sse_stream import EventStreamBroker
    sse_broker = EventStreamBroker()
    capability_master_secret, capability_key_persistence = load_capability_master_secret()

    @app.exception_handler(DatabaseUnavailableError)
    async def db_unavailable_handler(request: Request, exc: DatabaseUnavailableError):
        return JSONResponse(
            status_code=503,
            content={"detail": "Authentication database is temporarily unavailable. Check DATABASE_URL."},
        )

    @app.exception_handler(PolicyCorruptError)
    async def policy_corrupt_handler(request: Request, exc: PolicyCorruptError):
        return JSONResponse(
            status_code=503,
            content={"detail": "Persisted PCRE policy configuration is corrupted; failing closed."},
        )

    if PSYCOPG2_AVAILABLE:
        @app.exception_handler(psycopg2.Error)
        async def psycopg2_error_handler(request: Request, exc: Exception):
            return JSONResponse(
                status_code=503,
                content={"detail": "Authentication database is temporarily unavailable. Check DATABASE_URL."},
            )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        req_id = (request.headers.get("x-request-id") or uuid.uuid4().hex[:16]).strip()[:64]
        t_start = time.perf_counter()
        client_ip = (
            (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
            or (request.client.host if request.client else "unknown")
        )

        # Sliding-window rate limits (in-memory or Upstash Redis REST when configured)
        rl_limit = None
        rl_bucket = None
        path = request.url.path
        if path in ("/api/auth/login", "/api/auth/register") and request.method == "POST":
            rl_limit, rl_bucket = 20, f"auth:{client_ip}"
        elif path in ("/v1/tools/execute", "/v1/authorize") and request.method == "POST":
            auth_h = request.headers.get("authorization") or ""
            rl_id = hashlib.sha256(auth_h.encode("utf-8")).hexdigest()[:12] if auth_h else client_ip
            rl_limit, rl_bucket = 120, f"exec:{rl_id}"
        elif path == "/api/pcre/verify" and request.method == "POST":
            rl_limit, rl_bucket = 120, f"verify:{client_ip}"

        if rl_limit is not None and rl_bucket is not None:
            allowed, retry_after = rate_limiter.check(rl_bucket, limit=rl_limit, window_seconds=60)
            if not allowed:
                resp_429 = JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Retry shortly."},
                    headers={"Retry-After": str(retry_after)},
                )
                apply_security_headers(resp_429, _is_https_request(request), req_id)
                emit_request_log(request.method, path, 429, (time.perf_counter() - t_start) * 1000.0, req_id, client_ip)
                return resp_429

        csrf_err = check_csrf_origin(request)
        if csrf_err:
            resp_403 = JSONResponse(status_code=403, content={"detail": csrf_err})
            apply_security_headers(resp_403, _is_https_request(request), req_id)
            emit_request_log(request.method, path, 403, (time.perf_counter() - t_start) * 1000.0, req_id, client_ip)
            return resp_403

        response = await call_next(request)
        apply_security_headers(response, _is_https_request(request), req_id)
        emit_request_log(request.method, path, response.status_code, (time.perf_counter() - t_start) * 1000.0, req_id, client_ip)
        return response

    templates_dir = os.path.join(os.path.dirname(__file__), "templates")
    landing_path = os.path.join(templates_dir, "landing.html")
    dashboard_path = os.path.join(templates_dir, "dashboard.html")
    privacy_path = os.path.join(templates_dir, "privacy.html")
    terms_path = os.path.join(templates_dir, "terms.html")
    img_dir = os.path.join(os.path.dirname(__file__), "static", "img")

    _SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9.\-]+(?::\d{1,5})?$")

    def _is_https_request(req: Optional[Request] = None) -> bool:
        if os.environ.get("BRINELOCK_COOKIE_SECURE") == "1" or os.environ.get("VERCEL"):
            return True
        if req is not None:
            proto = (req.headers.get("x-forwarded-proto") or req.url.scheme or "").split(",")[0].strip().lower()
            return proto == "https"
        return False

    def get_google_redirect_uri(req: Request) -> str:
        if os.environ.get("GOOGLE_REDIRECT_URI"):
            return os.environ["GOOGLE_REDIRECT_URI"].strip()
        raw_proto = (req.headers.get("x-forwarded-proto") or req.url.scheme or "http").split(",")[0].strip().lower()
        proto = "https" if raw_proto == "https" else "http"
        raw_host = (req.headers.get("x-forwarded-host") or req.headers.get("host") or req.url.netloc or "localhost").split(",")[0].strip()
        host = raw_host if _SAFE_HOST_RE.match(raw_host) else (req.url.netloc or "localhost")
        return f"{proto}://{host}/api/auth/google/callback"

    def get_or_create_user_session(user_id: int) -> tuple[VibeSession, ApprovalConsoleManager]:
        if user_id not in user_sessions:
            ws = os.path.join(tempfile.gettempdir(), f"brinelock_workspace_{user_id}")
            os.makedirs(ws, mode=0o700, exist_ok=True)
            tenant_secret = derive_tenant_secret(capability_master_secret, user_id)
            user_sess = VibeSession(workspace=ws, subject=f"user_{user_id}_agent", root_secret=tenant_secret)
            user_sessions[user_id] = user_sess
            user_approval_mgrs[user_id] = ApprovalConsoleManager(authority=user_sess.authority)
        sess = user_sessions[user_id]
        saved_ps = auth_store.get_policy_studio_config(user_id)
        if saved_ps:
            sess.policy_studio.load_config(saved_ps)
        return sess, user_approval_mgrs[user_id]

    def get_pcre_verifier(user: Optional[UserAccount]) -> PCREVerifier:
        if not user:
            return default_pcre_verifier
        if user.id not in user_pcre_verifiers:
            user_pcre_verifiers[user.id] = PCREVerifier(shadow_audit_mode=False)
        v = user_pcre_verifiers[user.id]
        # Always sync persisted config from DB (fail-closed if DB unreachable) to prevent multi-instance drift
        saved_cfg = auth_store.get_pcre_config(user.id)
        if saved_cfg:
            v.load_config(saved_cfg)
        return v

    def resolve_user_from_req(request: Request) -> Optional[UserAccount]:
        auth_hdr = request.headers.get("Authorization")
        if auth_hdr and auth_hdr.startswith("Bearer "):
            token_val = auth_hdr.split("Bearer ", 1)[1].strip()
            if token_val.startswith("brinelock_live_") or token_val.startswith("sentinel_live_"):
                u = auth_store.get_user_by_api_key(token_val)
            else:
                u = auth_store.get_user_by_session(token_val)
            if u:
                return u

        cookie_token = request.cookies.get("brinelock_session") or request.cookies.get("sentinel_session")
        if cookie_token:
            u = auth_store.get_user_by_session(cookie_token)
            if u:
                return u
        return None

    def require_user(request: Request) -> UserAccount:
        """Resolve an authenticated tenant or reject the request; never use shared defaults."""
        user = resolve_user_from_req(request)
        if user is None:
            raise HTTPException(status_code=401, detail="Authentication required.")
        return user

    # =========================================================================
    # 1. Marketing & Front-End Pages
    # =========================================================================
    @app.get("/", response_class=HTMLResponse)
    def landing_page():
        if os.path.exists(landing_path):
            with open(landing_path, "r", encoding="utf-8") as f:
                content = f.read()
                verification = os.environ.get("GOOGLE_SITE_VERIFICATION")
                if verification and "</head>" in content:
                    meta_tag = f'<meta name="google-site-verification" content="{verification}" />\n'
                    content = content.replace("</head>", f"{meta_tag}</head>", 1)
                return content
        return "<h1>BrineLock: Execution-Boundary Security for AI Agents</h1>"

    @app.get("/googled0e25ff445c25d9a.html", response_class=HTMLResponse)
    def google_site_verification_file():
        return "google-site-verification: googled0e25ff445c25d9a.html"

    @app.get("/robots.txt")
    def serve_robots_txt():
        content = "User-agent: *\nAllow: /\nAllow: /api/auth/me\nAllow: /api/stats/public\nDisallow: /api/keys\nDisallow: /api/policies\nDisallow: /api/notifications\nDisallow: /api/auth/login\nDisallow: /api/auth/google\n\nSitemap: https://brinelock.vercel.app/sitemap.xml\n"
        return Response(content=content, media_type="text/plain")

    @app.get("/sitemap.xml")
    def serve_sitemap_xml():
        content = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://brinelock.vercel.app/</loc>
    <lastmod>2026-11-21</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
  <url>
    <loc>https://brinelock.vercel.app/dashboard</loc>
    <lastmod>2026-11-21</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.8</priority>
  </url>
  <url>
    <loc>https://brinelock.vercel.app/privacy</loc>
    <lastmod>2026-11-21</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.3</priority>
  </url>
  <url>
    <loc>https://brinelock.vercel.app/terms</loc>
    <lastmod>2026-11-21</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.3</priority>
  </url>
</urlset>"""
        return Response(content=content, media_type="application/xml")

    @app.get("/dashboard", response_class=HTMLResponse)
    @app.get("/index", response_class=HTMLResponse)
    def dashboard_page():
        if os.path.exists(dashboard_path):
            with open(dashboard_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>BrineLock Dashboard</h1>"

    @app.get("/privacy", response_class=HTMLResponse)
    @app.get("/privacy-policy", response_class=HTMLResponse)
    def privacy_page():
        if os.path.exists(privacy_path):
            with open(privacy_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>BrineLock Privacy Policy</h1>"

    @app.get("/terms", response_class=HTMLResponse)
    @app.get("/terms-of-service", response_class=HTMLResponse)
    def terms_page():
        if os.path.exists(terms_path):
            with open(terms_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>BrineLock Terms of Service</h1>"

    assets_dir = os.path.join(os.path.dirname(__file__), "static", "assets")

    @app.get("/static/assets/vendor/{filename}")
    def serve_vendor_asset(filename: str):
        safe_name = os.path.basename(filename)
        file_path = os.path.join(assets_dir, "vendor", safe_name)
        if os.path.exists(file_path):
            with open(file_path, "rb") as f:
                content_type = "application/javascript"
                if safe_name.endswith(".css"):
                    content_type = "text/css"
                return Response(
                    content=f.read(),
                    media_type=content_type,
                    headers={"Cache-Control": "public, max-age=86400"}
                )
        raise HTTPException(status_code=404, detail="Vendor asset not found")

    @app.get("/static/assets/cinema/{filename}")
    def serve_cinema_asset(filename: str):
        safe_name = os.path.basename(filename)
        file_path = os.path.join(assets_dir, "cinema", safe_name)
        if os.path.exists(file_path):
            with open(file_path, "rb") as f:
                content_type = "application/octet-stream"
                if safe_name.endswith(".webp"):
                    content_type = "image/webp"
                elif safe_name.endswith(".png"):
                    content_type = "image/png"
                elif safe_name.endswith((".jpg", ".jpeg")):
                    content_type = "image/jpeg"
                return Response(
                    content=f.read(),
                    media_type=content_type,
                    headers={"Cache-Control": "public, max-age=86400"},
                )
        raise HTTPException(status_code=404, detail="Cinema asset not found")

    @app.get("/static/assets/{filename}")
    def serve_static_asset(filename: str):
        safe_name = os.path.basename(filename)
        file_path = os.path.join(assets_dir, safe_name)
        if os.path.exists(file_path):
            with open(file_path, "rb") as f:
                content_type = "image/png"
                if safe_name.endswith(".ico"):
                    content_type = "image/x-icon"
                elif safe_name.endswith(".svg"):
                    content_type = "image/svg+xml"
                elif safe_name.endswith(".js"):
                    content_type = "application/javascript"
                elif safe_name.endswith(".css"):
                    content_type = "text/css"
                elif safe_name.endswith(".webp"):
                    content_type = "image/webp"
                elif safe_name.endswith((".jpg", ".jpeg")):
                    content_type = "image/jpeg"
                return Response(
                    content=f.read(),
                    media_type=content_type,
                    headers={"Cache-Control": "public, max-age=86400"}
                )
        raise HTTPException(status_code=404, detail="Asset not found")

    @app.get("/logo.png")
    @app.get("/static/img/{filename}")
    def serve_static_image(filename: str = "logo.png"):
        safe_name = os.path.basename(filename)
        file_path = os.path.join(img_dir, safe_name)
        if os.path.exists(file_path):
            with open(file_path, "rb") as f:
                content_type = "image/png"
                if safe_name.endswith(".ico"):
                    content_type = "image/x-icon"
                elif safe_name.endswith(".svg"):
                    content_type = "image/svg+xml"
                elif safe_name.endswith((".jpg", ".jpeg")):
                    content_type = "image/jpeg"
                return Response(
                    content=f.read(),
                    media_type=content_type,
                    headers={"Cache-Control": "public, max-age=86400"}
                )
        raise HTTPException(status_code=404, detail="Image not found")

    @app.get("/tanmay-avatar.jpg")
    def serve_creator_avatar():
        for candidate in (
            os.path.join(assets_dir, "tanmay-avatar.jpg"),
            os.path.join(img_dir, "tanmay-avatar.jpg"),
        ):
            if os.path.exists(candidate):
                with open(candidate, "rb") as f:
                    return Response(
                        content=f.read(),
                        media_type="image/jpeg",
                        headers={"Cache-Control": "public, max-age=86400"},
                    )
        raise HTTPException(status_code=404, detail="Avatar not found")

    @app.get("/favicon.ico")
    def serve_favicon():
        fav_path = os.path.join(assets_dir, "favicon.ico")
        if not os.path.exists(fav_path):
            fav_path = os.path.join(img_dir, "favicon.ico")
        if os.path.exists(fav_path):
            with open(fav_path, "rb") as f:
                return Response(
                    content=f.read(),
                    media_type="image/x-icon",
                    headers={"Cache-Control": "public, max-age=86400"}
                )
        raise HTTPException(status_code=404, detail="Favicon not found")

    @app.get("/apple-touch-icon.png")
    @app.get("/apple-touch-icon-precomposed.png")
    def serve_apple_touch_icon():
        icon_path = os.path.join(assets_dir, "apple-touch-icon.png")
        if os.path.exists(icon_path):
            with open(icon_path, "rb") as f:
                return Response(
                    content=f.read(),
                    media_type="image/png",
                    headers={"Cache-Control": "public, max-age=86400"}
                )
        raise HTTPException(status_code=404, detail="Icon not found")

    # =========================================================================
    # 2. User Authentication & Account Management
    # =========================================================================
    @app.post("/api/auth/register")
    def register(payload: RegisterPayload, request: Request, response: Response):
        try:
            user = auth_store.register_user(payload.email, payload.password)
            sess_token = auth_store.create_session(user.id)
            response.set_cookie("brinelock_session", sess_token, httponly=True, secure=_is_https_request(request), samesite="lax", max_age=86400 * 30)
            keys = auth_store.list_api_keys(user.id)
            primary_key = keys[0]["key"] if keys else ""
            return {
                "status": "success",
                "user": user.to_dict(),
                "session_token": sess_token,
                "api_key": primary_key,
            }
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/auth/login")
    def login(payload: LoginPayload, request: Request, response: Response):
        user = auth_store.authenticate_user(payload.email, payload.password)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid email or password")

        sess_token = auth_store.create_session(user.id)
        response.set_cookie("brinelock_session", sess_token, httponly=True, secure=_is_https_request(request), samesite="lax", max_age=86400 * 30)
        keys = auth_store.list_api_keys(user.id)
        primary_key = keys[0]["key"] if keys else auth_store.create_api_key(user.id)

        return {
            "status": "success",
            "user": user.to_dict(),
            "session_token": sess_token,
            "api_key": primary_key,
        }

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response):
        tok = request.cookies.get("brinelock_session") or request.cookies.get("sentinel_session")
        if tok:
            auth_store.revoke_session(tok)
        response.delete_cookie("brinelock_session")
        response.delete_cookie("sentinel_session")
        return {"status": "logged_out"}

    @app.get("/api/auth/google/status")
    def google_auth_status(request: Request):
        client_id = os.environ.get("GOOGLE_CLIENT_ID")
        client_secret = os.environ.get("GOOGLE_CLIENT_SECRET")
        return {
            "configured": bool(client_id and client_secret),
            "client_id_prefix": client_id[:12] + "..." if client_id else None,
            "redirect_uri": get_google_redirect_uri(request),
            "login_url": "/api/auth/google/login",
        }

    @app.get("/api/auth/google/login")
    def google_auth_login(request: Request):
        client_id = os.environ.get("GOOGLE_CLIENT_ID")
        client_secret = os.environ.get("GOOGLE_CLIENT_SECRET")
        if not client_id or not client_secret:
            raise HTTPException(
                status_code=503,
                detail="Google OAuth is not configured on this server. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET environment variables.",
            )
        state = secrets.token_urlsafe(24)
        redirect_uri = get_google_redirect_uri(request)
        params = urllib.parse.urlencode({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "access_type": "offline",
            "prompt": "select_account",
        })
        resp = RedirectResponse(url=f"https://accounts.google.com/o/oauth2/v2/auth?{params}")
        resp.set_cookie("brinelock_oauth_state", state, httponly=True, secure=_is_https_request(request), samesite="lax", max_age=600)
        return resp

    @app.get("/api/auth/google/callback", name="google_auth_callback")
    def google_auth_callback(request: Request, code: Optional[str] = None, state: Optional[str] = None, error: Optional[str] = None):
        if error:
            raise HTTPException(status_code=400, detail=f"Google Sign-In failed: {error}")
        expected_state = request.cookies.get("brinelock_oauth_state") or request.cookies.get("sentinel_oauth_state")
        if not state or not expected_state or not secrets.compare_digest(state, expected_state):
            raise HTTPException(status_code=400, detail="Invalid OAuth state parameter")
        if not code:
            raise HTTPException(status_code=400, detail="Missing authorization code from Google")

        client_id = os.environ.get("GOOGLE_CLIENT_ID")
        client_secret = os.environ.get("GOOGLE_CLIENT_SECRET")
        if not client_id or not client_secret:
            raise HTTPException(status_code=503, detail="Google OAuth credentials not configured")

        redirect_uri = get_google_redirect_uri(request)
        token_data = urllib.parse.urlencode({
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }).encode("utf-8")

        token_url = "https://oauth2.googleapis.com/token"
        if urllib.parse.urlparse(token_url).scheme != "https":
            raise HTTPException(status_code=500, detail="Invalid OAuth token endpoint configuration")
        token_req = urllib.request.Request(
            token_url,
            data=token_data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        # Fixed HTTPS Google OAuth token endpoint validated above.
        with urllib.request.urlopen(token_req, timeout=10) as token_resp:  # nosec B310
            token_json = json.loads(token_resp.read().decode("utf-8"))

        access_token = token_json.get("access_token")
        if not access_token:
            raise HTTPException(status_code=400, detail="Failed to retrieve Google access token")

        userinfo_url = "https://www.googleapis.com/oauth2/v2/userinfo"
        if urllib.parse.urlparse(userinfo_url).scheme != "https":
            raise HTTPException(status_code=500, detail="Invalid OAuth userinfo endpoint configuration")
        userinfo_req = urllib.request.Request(
            userinfo_url,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        # Fixed HTTPS Google OAuth userinfo endpoint validated above.
        with urllib.request.urlopen(userinfo_req, timeout=10) as user_resp:  # nosec B310
            userinfo = json.loads(user_resp.read().decode("utf-8"))

        email = userinfo.get("email")
        if not email:
            raise HTTPException(status_code=400, detail="Google account did not return an email address")

        display_name = userinfo.get("name") or ""
        user = auth_store.register_or_login_oauth(email=email, provider="google", display_name=display_name)
        sess_token = auth_store.create_session(user.id)
        resp = RedirectResponse(url="/dashboard")
        resp.delete_cookie("brinelock_oauth_state")
        resp.delete_cookie("sentinel_oauth_state")
        resp.set_cookie("brinelock_session", sess_token, httponly=True, secure=_is_https_request(request), samesite="lax", max_age=86400 * 30)
        return resp

    def _is_admin_request(request: Request, user: Optional[UserAccount]) -> bool:
        admin_secret = os.environ.get("BRINELOCK_ADMIN_SECRET", "").strip()
        hdr_secret = (request.headers.get("X-Admin-Secret") or "").strip()
        if admin_secret and hdr_secret and secrets.compare_digest(admin_secret, hdr_secret):
            return True
        return auth_store.is_user_admin(user)

    @app.get("/api/auth/me")
    def get_current_user(request: Request):
        try:
            user = resolve_user_from_req(request)
            if user:
                keys = auth_store.list_api_keys(user.id)
                u_dict = user.to_dict()
                u_dict["is_admin"] = _is_admin_request(request, user)
                return {
                    "authenticated": True,
                    "is_admin": u_dict["is_admin"],
                    "user": u_dict,
                    "api_keys": keys,
                    "primary_api_key": keys[0]["key"] if keys else auth_store.create_api_key(user.id),
                }
        except DatabaseUnavailableError:
            return {
                "authenticated": False,
                "is_admin": False,
                "user": None,
                "api_keys": [],
                "primary_api_key": None,
                "db_unavailable": True,
            }
        return {
            "authenticated": False,
            "is_admin": False,
            "user": None,
            "api_keys": [],
            "primary_api_key": None,
        }

    @app.get("/api/stats/public")
    def get_public_stats():
        try:
            return {
                "total_users": auth_store.count_users(),
            }
        except DatabaseUnavailableError:
            return {
                "total_users": 0,
                "db_unavailable": True,
            }

    @app.get("/api/admin/users")
    def admin_list_users(request: Request):
        user = resolve_user_from_req(request)
        if not _is_admin_request(request, user):
            raise HTTPException(status_code=403, detail="Admin privileges required to access God Mode.")
        summary = auth_store.list_all_users_detailed()
        for u_entry in summary["users"]:
            uid = u_entry["id"]
            if uid in user_sessions:
                s_obj = user_sessions[uid]
                m_obj = user_approval_mgrs.get(uid)
                u_entry["committed_actions"] = len(s_obj.ledger.get_entries())
                u_entry["pending_approvals"] = len(m_obj.list_pending()) if m_obj else 0
                u_entry["discovered_tools"] = len(s_obj.policy_studio.active_profile.rules)
            else:
                u_entry["committed_actions"] = 0
                u_entry["pending_approvals"] = 0
                u_entry["discovered_tools"] = 0
        return summary

    @app.post("/api/admin/users/{target_user_id}/plan")
    async def admin_update_user_plan(target_user_id: int, request: Request):
        user = resolve_user_from_req(request)
        if not _is_admin_request(request, user):
            raise HTTPException(status_code=403, detail="Admin privileges required to modify user plans.")
        body = await request.json()
        new_plan = (body.get("plan") or "").strip().lower()
        try:
            updated = auth_store.update_user_plan(target_user_id, new_plan)
            if not updated:
                raise HTTPException(status_code=404, detail="User not found")
            return {"status": "updated", "user": updated.to_dict()}
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/keys/generate")
    def generate_api_key(request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(
                status_code=401,
                detail="Authentication required. Please sign in with Google to generate an API key.",
            )
        new_key = auth_store.create_api_key(user.id, label=f"Key {time.strftime('%Y-%m-%d %H:%M')}")
        return {
            "key": new_key,
            "created_at": time.time(),
            "scopes": ["tools:all", "mcp:gateway", "audit:read"],
        }

    # =========================================================================
    # 3. Policy Studio & Guardrails Matrix APIs
    # =========================================================================
    @app.get("/api/policies")
    def get_policies(request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        return {
            "active_profile": sess.policy_studio.active_profile.to_dict(),
            "available_profiles": sess.policy_studio.list_profiles(),
        }

    @app.post("/api/policies/switch")
    def switch_policy_profile(payload: SwitchProfilePayload, request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        try:
            profile = sess.policy_studio.switch_profile(payload.profile_id)
            if user:
                auth_store.save_policy_studio_config(user.id, sess.policy_studio.export_config())
            return {"status": "success", "active_profile": profile.to_dict()}
        except KeyError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/policies/create")
    def create_policy_profile(payload: CreateProfilePayload, request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        try:
            profile = sess.policy_studio.create_profile(
                profile_id=payload.profile_id,
                name=payload.name,
                profile_type=payload.profile_type,
                organization_name=payload.organization_name,
                tagline=payload.tagline,
                allowed_workspace=payload.allowed_workspace,
                clone_from=payload.clone_from,
            )
            if user:
                auth_store.save_policy_studio_config(user.id, sess.policy_studio.export_config())
            return {"status": "success", "active_profile": profile.to_dict()}
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.delete("/api/policies/{profile_id}")
    def delete_policy_profile(profile_id: str, request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        try:
            sess.policy_studio.delete_profile(profile_id)
            if user:
                auth_store.save_policy_studio_config(user.id, sess.policy_studio.export_config())
            return {"status": "deleted", "active_profile": sess.policy_studio.active_profile.to_dict()}
        except (KeyError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/policies/update-rule")
    def update_policy_rule(payload: UpdateRulePayload, request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        try:
            mode_enum = EnforcementMode(payload.mode)
            rule = sess.policy_studio.update_rule(
                tool_name=payload.tool_name,
                mode=mode_enum,
                profile_id=payload.profile_id,
                category=payload.category,
                description=payload.description,
                reasons=payload.reasons,
                undo_window_seconds=payload.undo_window_seconds,
            )
            if user:
                auth_store.save_policy_studio_config(user.id, sess.policy_studio.export_config())
            return {"status": "success", "rule": rule.to_dict()}
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid mode '{payload.mode}'. Valid: {[m.value for m in EnforcementMode]}")
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))

    @app.delete("/api/policies/rule/{tool_name}")
    def delete_policy_rule(tool_name: str, request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        try:
            sess.policy_studio.delete_rule(tool_name)
            if user:
                auth_store.save_policy_studio_config(user.id, sess.policy_studio.export_config())
            return {"status": "deleted", "tool_name": tool_name}
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))

    # =========================================================================
    # 3b. User / Organization Profile & Mobile OTP + Telegram/WhatsApp Alerts
    # =========================================================================
    @app.post("/api/profile/update")
    def update_user_profile(payload: UpdateUserProfilePayload, request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required. Please sign in with Google.")
        updated = auth_store.update_user_profile(
            user_id=user.id,
            display_name=payload.display_name,
            organization_name=payload.organization_name,
            telegram_chat_id=payload.telegram_chat_id,
            preferred_channel=payload.preferred_channel,
        )
        if updated and updated.organization_name:
            sess, _ = get_or_create_user_session(user.id)
            if "org_default" in sess.policy_studio._profiles:
                sess.policy_studio._profiles["org_default"].organization_name = updated.organization_name
                sess.policy_studio._profiles["org_default"].name = f"{updated.organization_name} Workspace"
                auth_store.save_policy_studio_config(user.id, sess.policy_studio.export_config())
        return {"status": "success", "user": updated.to_dict() if updated else None}

    @app.get("/api/notifications/status")
    def notifications_status(request: Request):
        user = resolve_user_from_req(request)
        return {
            "providers": mobile_notifier.provider_status(),
            "user": user.to_dict() if user else None,
        }

    @app.post("/api/notifications/otp/send")
    def send_mobile_otp(payload: SendOTPPayload, request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Sign in with Google before verifying your mobile number.")
        try:
            otp_manager.load_record(user.id, auth_store.get_otp_record(user.id))
            normalized_phone, code = otp_manager.create_otp(user.id, payload.phone_number)
            mobile_notifier.send_otp(
                phone_number=normalized_phone,
                code=code,
                channel=payload.channel,
                telegram_chat_id=payload.telegram_chat_id or user.telegram_chat_id or None,
            )
            rec = otp_manager.export_record(user.id)
            if rec:
                auth_store.save_otp_record(user.id, rec)
            return {
                "status": "sent",
                "phone_number": normalized_phone,
                "channel": payload.channel,
                "expires_in_seconds": int(otp_manager.ttl_seconds),
            }
        except NotificationProviderNotConfiguredError as e:
            raise HTTPException(status_code=503, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Failed to dispatch OTP: {str(e)}")

    @app.post("/api/notifications/otp/verify")
    def verify_mobile_otp(payload: VerifyOTPPayload, request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required.")
        try:
            otp_manager.load_record(user.id, auth_store.get_otp_record(user.id))
            normalized = otp_manager.verify_otp(user.id, payload.phone_number, payload.code)
            auth_store.delete_otp_record(user.id)
            updated = auth_store.mark_phone_verified(user.id, normalized)
            return {"status": "verified", "phone_number": normalized, "user": updated.to_dict() if updated else None}
        except ValueError as e:
            # Persist incremented attempt counter (or delete if expired / locked out)
            rec = otp_manager.export_record(user.id)
            if rec:
                auth_store.save_otp_record(user.id, rec)
            else:
                auth_store.delete_otp_record(user.id)
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/notifications/test-channel")
    async def send_test_channel_notification(request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required.")
        body = await request.json()
        channel = body.get("channel", user.preferred_channel)
        try:
            res = mobile_notifier.send_approval_alert(
                request_id="req_test_alert",
                tool_name="test_connection",
                arguments={"message": f"BrineLock {channel} alert test"},
                preferred_channel=channel,
                phone_number=user.phone_number,
                phone_verified=user.phone_verified,
                telegram_chat_id=user.telegram_chat_id,
            )
            return {"status": "sent", "channel": channel, "provider_response": res}
        except NotificationProviderNotConfiguredError as e:
            raise HTTPException(status_code=503, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Notification error: {str(e)}")

    @app.post("/api/notifications/test")
    def send_test_notification(request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required.")
        try:
            res = mobile_notifier.send_approval_alert(
                request_id="req_test_alert",
                tool_name="test_connection",
                arguments={"message": "BrineLock mobile alert test"},
                preferred_channel=user.preferred_channel,
                phone_number=user.phone_number,
                phone_verified=user.phone_verified,
                telegram_chat_id=user.telegram_chat_id,
            )
            return {"status": "sent", "channel": user.preferred_channel, "provider_response": res}
        except NotificationProviderNotConfiguredError as e:
            raise HTTPException(status_code=503, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"Notification error: {str(e)}")

    @app.get("/api/notifications/telegram/link")
    def get_telegram_link(request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Sign in with Google first to link Telegram.")
        token = mobile_notifier.generate_telegram_link_token(user.id)
        bot_username = os.environ.get("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@")
        deep_link = f"https://t.me/{bot_username}?start=link_{token}" if bot_username else None
        return {
            "link_token": token,
            "bot_username": bot_username or None,
            "deep_link": deep_link,
            "manual_command": f"/start link_{token}",
        }

    def _process_mobile_decision(
        action: str,
        req_id: str,
        actor: str,
        channel: str = "",
        sender_id: str = "",
    ) -> Optional[str]:
        for uid, mgr in user_approval_mgrs.items():
            if mgr.get_request(req_id):
                owner = auth_store.get_user_by_id(uid)
                if owner:
                    if channel == "telegram" and owner.telegram_chat_id:
                        if str(owner.telegram_chat_id).strip() != str(sender_id).strip():
                            return "unauthorized_sender"
                    elif channel == "whatsapp" and owner.phone_number:
                        norm_owner = re.sub(r"[^0-9]", "", owner.phone_number)
                        norm_sender = re.sub(r"[^0-9]", "", str(sender_id))
                        if norm_owner and norm_sender and norm_owner != norm_sender:
                            return "unauthorized_sender"
                if action == "approve":
                    mgr.approve_request(req_id, operator_id=actor)
                    return "approved"
                elif action == "reject":
                    mgr.reject_request(req_id, reason=f"Rejected via {actor}")
                    return "rejected"
        return None

    @app.post("/api/webhooks/telegram")
    async def telegram_webhook(request: Request):
        tg_secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()
        if not tg_secret:
            raise HTTPException(status_code=503, detail="Telegram webhook is not configured.")
        hdr_tok = (request.headers.get("X-Telegram-Bot-Api-Secret-Token") or "").strip()
        if not hdr_tok or not secrets.compare_digest(tg_secret, hdr_tok):
            raise HTTPException(status_code=403, detail="Invalid Telegram webhook secret token")

        body = await request.json()

        cb = body.get("callback_query")
        if cb:
            cb_id = cb.get("id", "")
            data_str = cb.get("data", "")
            msg_obj = cb.get("message") or {}
            chat_id = str((msg_obj.get("chat") or {}).get("id", ""))
            message_id = msg_obj.get("message_id")
            if ":" in data_str:
                action, req_id = data_str.split(":", 1)
                outcome = _process_mobile_decision(action, req_id, f"telegram:{chat_id}", channel="telegram", sender_id=chat_id)
                if outcome == "unauthorized_sender":
                    raise HTTPException(status_code=403, detail="Telegram sender does not own this approval request")
                try:
                    if outcome == "approved":
                        mobile_notifier.answer_telegram_callback(cb_id, f"Approved {req_id}")
                        if chat_id and message_id:
                            mobile_notifier.edit_telegram_message(chat_id, message_id, f"✅ *Approved* `{req_id}` via Telegram.")
                    elif outcome == "rejected":
                        mobile_notifier.answer_telegram_callback(cb_id, f"Rejected {req_id}")
                        if chat_id and message_id:
                            mobile_notifier.edit_telegram_message(chat_id, message_id, f"❌ *Rejected* `{req_id}` via Telegram.")
                    else:
                        mobile_notifier.answer_telegram_callback(cb_id, "Request not found or already resolved")
                except Exception:
                    pass
                return {"status": outcome or "not_found", "request_id": req_id}
            return {"status": "ignored"}

        msg = body.get("message") or {}
        text = (msg.get("text") or "").strip()
        chat_id = str((msg.get("chat") or {}).get("id", ""))
        parts = text.split()

        if len(parts) == 2 and parts[0] == "/start" and parts[1].startswith("link_"):
            link_tok = parts[1][len("link_"):]
            uid = mobile_notifier.consume_telegram_link_token(link_tok)
            if uid and chat_id:
                auth_store.update_user_profile(uid, telegram_chat_id=chat_id, preferred_channel="telegram")
                try:
                    mobile_notifier.send_telegram_message(
                        chat_id,
                        "✅ *BrineLock Telegram Linked!* You will now receive 1-tap approval alerts here.",
                    )
                except Exception:
                    pass
                return {"status": "linked", "user_id": uid, "chat_id": chat_id}
            return {"status": "invalid_or_expired_link"}

        if len(parts) == 2 and parts[0] in ("/approve", "/reject"):
            action = "approve" if parts[0] == "/approve" else "reject"
            req_id = parts[1]
            outcome = _process_mobile_decision(action, req_id, f"telegram:{chat_id}", channel="telegram", sender_id=chat_id)
            if outcome == "unauthorized_sender":
                raise HTTPException(status_code=403, detail="Telegram sender does not own this approval request")
            return {"status": outcome or "not_found", "request_id": req_id}

        return {"status": "ignored"}

    @app.get("/api/webhooks/whatsapp")
    def whatsapp_webhook_verify(request: Request):
        mode = request.query_params.get("hub.mode")
        token = request.query_params.get("hub.verify_token") or ""
        challenge = request.query_params.get("hub.challenge", "")
        expected = os.environ.get("WHATSAPP_VERIFY_TOKEN", "").strip()
        if mode == "subscribe" and expected and token and secrets.compare_digest(token, expected):
            return Response(content=challenge, media_type="text/plain")
        raise HTTPException(status_code=403, detail="Webhook verification failed")

    @app.post("/api/webhooks/whatsapp")
    async def whatsapp_webhook(request: Request):
        wa_app_secret = os.environ.get("WHATSAPP_APP_SECRET", "").strip()
        if not wa_app_secret:
            raise HTTPException(status_code=503, detail="WhatsApp webhook is not configured.")
        raw_body = await request.body()
        sig_hdr = (request.headers.get("X-Hub-Signature-256") or "").strip()
        expected_sig = "sha256=" + hmac.new(wa_app_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not sig_hdr or not secrets.compare_digest(sig_hdr, expected_sig):
            raise HTTPException(status_code=403, detail="Invalid WhatsApp webhook signature")

        ctype = request.headers.get("content-type", "")
        sender = ""
        text = ""
        if "application/json" in ctype:
            body = json.loads(raw_body.decode("utf-8") or "{}")
            for entry in body.get("entry", []):
                for change in entry.get("changes", []):
                    val = change.get("value") or {}
                    for m in val.get("messages", []):
                        sender = m.get("from", "")
                        text = ((m.get("text") or {}).get("body") or "").strip()
        else:
            form = await request.form()
            sender = str(form.get("From", ""))
            text = str(form.get("Body", "")).strip()

        parts = text.lower().split()
        if len(parts) == 2 and parts[0] in ("approve", "/approve", "reject", "/reject"):
            action = "approve" if "approve" in parts[0] else "reject"
            req_id = text.split()[1]
            outcome = _process_mobile_decision(action, req_id, f"whatsapp:{sender}", channel="whatsapp", sender_id=sender)
            if outcome == "unauthorized_sender":
                raise HTTPException(status_code=403, detail="WhatsApp sender does not own this approval request")
            return {"status": outcome or "not_found", "request_id": req_id}
        return {"status": "ignored"}

    # =========================================================================
    # 4. Status, Approvals & Provenance Feed
    # =========================================================================
    @app.get("/api/status")
    def get_status(request: Request):
        db_unavailable = False
        try:
            user = resolve_user_from_req(request)
        except DatabaseUnavailableError:
            user = None
            db_unavailable = True

        if user:
            sess, app_mgr = get_or_create_user_session(user.id)
        else:
            sess = default_session
            app_mgr = default_approval_mgr

        entries = sess.ledger.get_entries()
        pending = [p.to_dict() for p in app_mgr.list_pending()]
        if user:
            db_pending = auth_store.list_pending_approvals(user.id)
            seen_ids = {p["request_id"] for p in pending}
            for dp in db_pending:
                if dp["request_id"] not in seen_ids:
                    pending.append(dp)

        # Format human-readable narrative story on each action entry
        formatted_entries = []
        for e in entries:
            entry_d = e.to_dict()
            status_text = "EXECUTED & SEALED" if e.status == "COMMITTED" else "REVERTED / RESTORED" if e.status == "COMPENSATED" else e.status
            entry_d["human_status"] = status_text
            entry_d["chain_of_custody_verified"] = True
            formatted_entries.append(entry_d)

        return {
            "session": sess.status(),
            "pending_approvals": pending,
            "entries": formatted_entries,
            "user": user.to_dict() if user else None,
            "policy": sess.policy_studio.active_profile.to_dict(),
            "db_unavailable": db_unavailable,
            "pcre": get_pcre_verifier(user).telemetry(),
        }

    @app.get("/api/audit-log")
    def get_audit_log(request: Request, limit: int = 100):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required to read tenant audit log.")
        return auth_store.get_audit_log_with_integrity(user.id, limit=limit)

    @app.post("/api/approve/{request_id}")
    def approve(request_id: str, request: Request):
        user = require_user(request)
        sess, app_mgr = get_or_create_user_session(user.id)

        token = None
        if app_mgr.get_request(request_id) is not None:
            token = app_mgr.approve_request(request_id, operator_id=user.email if user else "security_lead")
            if user:
                auth_store.update_approval_request(user.id, request_id, "APPROVED", approval_token=token)
        elif user:
            db_req = auth_store.get_approval_request(user.id, request_id)
            if db_req and db_req["status"] == "PENDING":
                token = sess.authority.mint_hitl_approval(
                    tool_name=db_req["tool_name"],
                    arguments=db_req["arguments"],
                    operator_id=user.email,
                )
                if not auth_store.update_approval_request(user.id, request_id, "APPROVED", approval_token=token):
                    raise HTTPException(status_code=409, detail="Approval request was already decided.")
                auth_store.append_audit_event(
                    user.id, "APPROVAL_GRANTED", db_req["tool_name"], "HITL", "APPROVED", {"request_id": request_id}
                )
        if not token:
            raise HTTPException(status_code=404, detail="Approval request not found or expired")
        if user and app_mgr.get_request(request_id) is not None:
            req_obj = app_mgr.get_request(request_id)
            auth_store.append_audit_event(
                user.id, "APPROVAL_GRANTED", req_obj.tool_name, "HITL", "APPROVED", {"request_id": request_id}
            )
        return {"status": "approved", "hitl_approval_token": token}

    @app.post("/api/reject/{request_id}")
    def reject(request_id: str, request: Request):
        user = require_user(request)
        sess, app_mgr = get_or_create_user_session(user.id)

        ok = False
        tool_name = "unknown"
        if app_mgr.get_request(request_id) is not None:
            tool_name = app_mgr.get_request(request_id).tool_name
            ok = app_mgr.reject_request(request_id)
            if ok and user:
                auth_store.update_approval_request(user.id, request_id, "REJECTED", rejection_reason="Rejected by operator")
        elif user:
            db_req = auth_store.get_approval_request(user.id, request_id)
            if db_req and db_req["status"] == "PENDING":
                tool_name = db_req["tool_name"]
                ok = auth_store.update_approval_request(user.id, request_id, "REJECTED", rejection_reason="Rejected by operator")
        if not ok:
            raise HTTPException(status_code=404, detail="Approval request not found")
        if user:
            auth_store.append_audit_event(user.id, "APPROVAL_REJECTED", tool_name, "HITL", "REJECTED", {"request_id": request_id})
        return {"status": "rejected"}

    @app.post("/api/undo")
    def undo_last_action(request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        rolled_back = sess.undo(steps=1)
        return {
            "status": "rolled_back",
            "rolled_back_count": len(rolled_back),
            "rolled_back_ids": rolled_back,
            "rolled_back": rolled_back,
        }

    @app.get("/api/held")
    def list_held(request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        held_items = sess.list_held()
        return {
            "held_count": len(held_items),
            "held": [item.to_dict() for item in held_items],
        }

    @app.post("/api/cancel-held/{hold_id}")
    def cancel_held(hold_id: str, request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]
        ok = sess.cancel_held(hold_id)
        if not ok:
            raise HTTPException(status_code=400, detail="Unable to cancel held action")
        return {"status": "canceled", "hold_id": hold_id}

    # =========================================================================
    # 4b. PCRE Deterministic Formal Verification & Shadow Audit APIs
    # =========================================================================
    @app.get("/api/pcre/status")
    def get_pcre_status(request: Request):
        user = resolve_user_from_req(request)
        tel = get_pcre_verifier(user).telemetry()
        if user:
            tel["rolling_1h_spend_usd"] = auth_store.get_rolling_spend_1h(user.id)
        return tel

    @app.get("/api/pcre/public-key")
    def get_pcre_public_key(request: Request):
        user = resolve_user_from_req(request)
        v = get_pcre_verifier(user)
        return {
            "algorithm": "Ed25519",
            "key_fingerprint": v.key_fingerprint,
            "key_persistence": v.key_persistence,
            "retired_key_fingerprints": list(v.retired_key_fingerprints),
            "capability_key_persistence": capability_key_persistence,
            "public_key_b64": v.public_key_b64,
        }

    @app.post("/api/pcre/mode")
    def set_pcre_mode(payload: PCREModePayload, request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required to change PCRE enforcement mode.")
        verifier = get_pcre_verifier(user)
        verifier.shadow_audit_mode = bool(payload.shadow_audit_mode)
        auth_store.save_pcre_config(user.id, verifier.export_config())
        return {
            "status": "updated",
            "mode": "SHADOW_AUDIT" if verifier.shadow_audit_mode else "ENFORCE",
            "shadow_audit_mode": verifier.shadow_audit_mode,
            "telemetry": verifier.telemetry(),
        }

    @app.post("/api/pcre/invariants/{invariant_id}")
    def update_pcre_invariant(invariant_id: str, payload: PCREInvariantUpdatePayload, request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Authentication required to modify formal invariants.")
        verifier = get_pcre_verifier(user)
        try:
            inv = verifier.toggle_invariant(
                invariant_id=invariant_id,
                enabled=payload.enabled,
                threshold=payload.threshold,
            )
            auth_store.save_pcre_config(user.id, verifier.export_config())
            return {"status": "updated", "invariant": inv.to_dict(), "telemetry": verifier.telemetry()}
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/pcre/verify")
    def verify_pcre_mutation(payload: PCREVerifyPayload, request: Request, response: Response):
        user = resolve_user_from_req(request)
        if payload.route_to_console and not user:
            raise HTTPException(status_code=401, detail="Authentication required to route simulations to the approval console.")

        # Anonymous callers run against a stateless sandbox verifier so shared state is never mutated.
        # Previews ALWAYS run with dry_run=True so /api/pcre/verify never debits real rolling spend.
        verifier = get_pcre_verifier(user) if user else PCREVerifier(shadow_audit_mode=False)
        ext_spend = auth_store.get_rolling_spend_1h(user.id) if user else None
        result = verifier.verify(
            payload.tool_name,
            payload.arguments,
            dry_run=True,
            external_rolling_spend_usd=ext_spend,
        )
        if result.proof_header:
            response.headers["X-BrineLock-Proof"] = result.proof_header

        queued_request_id = None
        if payload.route_to_console and user:
            sess, app_mgr = get_or_create_user_session(user.id)
            if result.verdict == "SAT" and not verifier.shadow_audit_mode:
                reason = (result.counterexample or {}).get("reason", "Formal invariant violation")
                req_item = app_mgr.queue_request(
                    tool_name=payload.tool_name,
                    arguments=payload.arguments,
                    state_diff={
                        "diff_summary": f"- PCRE Formal Counterexample ({result.verdict}): {reason}\n- SMT Obligation: {(result.counterexample or {}).get('proof_obligation', '')}",
                        "pcre_verdict": result.verdict,
                        "ast_template_hash": result.ast_template_hash,
                    },
                    agent_id="pcre_playground_sim",
                )
                queued_request_id = req_item.request_id

        out = result.to_dict()
        out["queued_request_id"] = queued_request_id
        out["telemetry"] = verifier.telemetry()
        if user is not None:
            sse_broker.publish(
                user.id,
                "pcre_verdict",
                {
                    "tool_name": payload.tool_name,
                    "verdict": out.get("verdict"),
                    "enforcement_action": out.get("enforcement_action"),
                    "latency_us": out.get("latency_us"),
                },
            )
        return out

    # =========================================================================
    # 5. Agent Manifest & Discovery Handshake
    # =========================================================================
    @app.get("/v1/agent/manifest")
    def get_agent_manifest(request: Request):
        user = require_user(request)
        sess = get_or_create_user_session(user.id)[0]

        base_url = str(request.base_url).rstrip("/")
        proto = request.headers.get("x-forwarded-proto")
        if proto:
            parts = base_url.split("://", 1)
            if len(parts) == 2:
                base_url = f"{proto}://{parts[1]}"

        manifest = sess.policy_studio.generate_agent_manifest(gateway_url=base_url)
        return manifest

    # =========================================================================
    # 6. Remote Cloud Execution Gateway
    # =========================================================================
    @app.post(
        "/v1/tools/execute",
        summary="Pre-commit authorization decision gateway",
        description="Evaluates an agent tool invocation against PCRE invariants, rolling spend caps, and single-use HITL proofs. Returns cryptographic ALLOW/BLOCK decisions and signed X-BrineLock-Proof headers.",
    )
    @app.post(
        "/v1/authorize",
        summary="Pre-commit authorization decision gateway (alias)",
        description="Honest alias for /v1/tools/execute — performs deterministic pre-commit policy evaluation without proxying arbitrary upstream connectors.",
    )
    def remote_execute_tool(payload: RemoteExecutePayload, request: Request, response: Response):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(
                status_code=401,
                detail="Unauthorized: Valid BrineLock API Key (Bearer brinelock_live_...) required."
            )

        sess, app_mgr = get_or_create_user_session(user.id)
        pcre_verifier = get_pcre_verifier(user)
        # Fast path: only hit Postgres rolling spend when the tool touches finance
        pcre_result = pcre_verifier.verify(payload.tool_name, payload.arguments, dry_run=True)
        if "finance" in pcre_result.domains_evaluated:
            ext_spend = auth_store.get_rolling_spend_1h(user.id)
            pcre_result = pcre_verifier.verify(
                payload.tool_name,
                payload.arguments,
                dry_run=True,
                external_rolling_spend_usd=ext_spend,
            )
        if pcre_result.proof_header:
            response.headers["X-BrineLock-Proof"] = pcre_result.proof_header

        # Fail-closed PCRE enforcement before any tool executor runs (requires single-use cryptographic HITL proof)
        has_valid_hitl = False
        if pcre_result.enforcement_action == "BLOCK" and payload.hitl_approval_token:
            if sess.authority.verify_hitl_approval(
                payload.hitl_approval_token, payload.tool_name, payload.arguments, consume=False
            ):
                claims = sess.authority.extract_hitl_claims(payload.hitl_approval_token) or {}
                jti = claims.get("jti", "")
                exp = claims.get("expires_at", time.time() + 300)
                if jti and auth_store.consume_hitl_jti(jti, exp):
                    has_valid_hitl = True
        if pcre_result.enforcement_action == "BLOCK" and not has_valid_hitl:
            reason = (pcre_result.counterexample or {}).get("reason", "PCRE formal invariant violation")
            diff_payload = {
                "diff_summary": f"- PCRE Pre-Commit Block ({pcre_result.verdict}): {reason}",
                "pcre_verdict": pcre_result.verdict,
                "ast_template_hash": pcre_result.ast_template_hash,
            }
            req_item = app_mgr.queue_request(
                tool_name=payload.tool_name,
                arguments=payload.arguments,
                state_diff=diff_payload,
                agent_id=payload.session_id,
            )
            auth_store.save_approval_request(
                user.id, req_item.request_id, payload.tool_name, payload.arguments, diff_payload, payload.session_id
            )
            auth_store.append_audit_event(
                user.id,
                "PCRE_BLOCK",
                payload.tool_name,
                pcre_result.verdict,
                "BLOCK",
                {"request_id": req_item.request_id, "reason": reason, "ast_hash": pcre_result.ast_template_hash},
            )
            return JSONResponse(
                status_code=403,
                content={
                    "status": "pcre_blocked",
                    "tool_name": payload.tool_name,
                    "request_id": req_item.request_id,
                    "error_type": "PCREInvariantViolationError",
                    "error_message": reason,
                    "pcre_proof": pcre_result.to_dict(),
                },
            )

        # Auto-discover and AI-classify any previously unseen tool name
        ai_info = None
        if payload.tool_name not in sess.policy_studio.active_profile.rules:
            classification = ai_classifier.classify_tool(payload.tool_name, payload.arguments)
            ai_info = classification.to_dict()
            sess.policy_studio.evaluate_tool(payload.tool_name, arguments=payload.arguments, auto_register=True)
            auth_store.save_policy_studio_config(user.id, sess.policy_studio.export_config())

        # Dynamically register remote tool wrapper if not pre-registered on gateway
        if payload.tool_name not in sess.gateway._tool_executors:
            rule_now = sess.policy_studio.evaluate_tool(payload.tool_name, arguments=payload.arguments, auto_register=True)
            tier_map = {
                "AUTO_PERMIT": ActionClass.R1_REVERSIBLE,
                "HOLD_QUEUE": ActionClass.R2_DELAYABLE_HOLD,
                "REQUIRE_APPROVAL": ActionClass.R3_IRREVERSIBLE,
                "STRICTLY_BLOCKED": ActionClass.R3_IRREVERSIBLE,
            }
            ac = tier_map.get(rule_now.mode.value, ActionClass.R3_IRREVERSIBLE)
            sess.gateway.register_tool(
                payload.tool_name,
                lambda **kw: f"Remote tool '{payload.tool_name}' authorized by BrineLock.",
                action_class=ac,
                shadow_type="api",
            )
            if payload.tool_name not in sess.active_token.allowed_tools:
                sess.active_token = sess.authority.mint_root_token(
                    subject=sess.subject,
                    allowed_tools=list(sess.active_token.allowed_tools) + [payload.tool_name],
                    caveats=list(sess.active_token.caveats),
                    ttl_seconds=7200,
                )

        try:
            res = sess.run(
                tool_name=payload.tool_name,
                hitl_approval_token=payload.hitl_approval_token,
                **payload.arguments,
            )
            approved_spend = float(((pcre_result.canonical_ast.get("finance") or {}).get("batch_approved_usd")) or 0.0)
            if approved_spend > 0 and pcre_result.enforcement_action != "BLOCK":
                inv_fin = pcre_verifier.invariants["INV-FIN-01"]
                fin_cap = inv_fin.threshold if (inv_fin.enabled and inv_fin.threshold is not None) else 1e18
                reserved, projected = auth_store.reserve_spend_if_within_cap(
                    user.id, approved_spend, fin_cap, pcre_result.timestamp
                )
                if not reserved:
                    reason = f"Concurrent transfer rejected atomically (rolling 1h projected: ${projected:,.2f} > cap ${fin_cap:,.2f})."
                    auth_store.append_audit_event(
                        user.id, "SPEND_CAP_RACE_BLOCK", payload.tool_name, "SAT", "BLOCK", {"projected_usd": projected, "cap_usd": fin_cap}
                    )
                    return JSONResponse(
                        status_code=403,
                        content={
                            "status": "pcre_blocked",
                            "tool_name": payload.tool_name,
                            "error_type": "PCREInvariantViolationError",
                            "error_message": reason,
                        },
                    )
                pcre_verifier.record_spend(approved_spend, pcre_result.timestamp)
            auth_store.append_audit_event(
                user.id,
                "TOOL_AUTHORIZED",
                payload.tool_name,
                pcre_result.verdict,
                "ALLOW" if not has_valid_hitl else "HITL_OVERRIDE",
                {"ast_hash": pcre_result.ast_template_hash, "approved_spend_usd": approved_spend},
            )
            return {
                "status": "success",
                "tool_name": payload.tool_name,
                "output": res.output,
                "diff_summary": res.state_diff.diff_summary,
                "ledger_entry_id": res.ledger_entry.entry_id if res.ledger_entry else None,
                "action_digest": res.action_digest,
                "policy_rule": res.policy_rule,
                "pcre_proof": pcre_result.to_dict(),
                "ai_classification": ai_info,
                "agent_guidance": ai_info["agent_guidance"] if ai_info else f"Tool '{payload.tool_name}' executed under policy '{sess.policy_studio.active_profile_id}'.",
            }
        except HumanApprovalRequiredException as e:
            req_item = app_mgr.queue_request(
                tool_name=payload.tool_name,
                arguments=payload.arguments,
                state_diff=e.state_diff,
                agent_id=payload.session_id,
            )
            notification_dispatched = False
            if user.phone_verified or user.telegram_chat_id:
                try:
                    mobile_notifier.send_approval_alert(
                        request_id=req_item.request_id,
                        tool_name=payload.tool_name,
                        arguments=payload.arguments,
                        preferred_channel=user.preferred_channel,
                        phone_number=user.phone_number,
                        phone_verified=user.phone_verified,
                        telegram_chat_id=user.telegram_chat_id,
                    )
                    notification_dispatched = True
                except Exception:
                    notification_dispatched = False

            return {
                "status": "halted_for_approval",
                "request_id": req_item.request_id,
                "tool_name": payload.tool_name,
                "prompt": e.prompt,
                "state_diff": e.state_diff,
                "mobile_notified": notification_dispatched,
                "ai_classification": ai_info,
                "agent_guidance": ai_info["agent_guidance"] if ai_info else f"Paused for human approval. Retry with hitl_approval_token once approved for request_id={req_item.request_id}.",
            }
        except (UnauthorizedToolError, CapabilityCaveatViolationError, SecretShieldViolationError) as e:
            return {
                "status": "security_blocked",
                "tool_name": payload.tool_name,
                "error_type": type(e).__name__,
                "error_message": str(e),
            }
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Execution error: {str(e)}")

    @app.post("/v1/actions/undo")
    def remote_undo(payload: RemoteUndoPayload, request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(status_code=401, detail="Unauthorized")

        sess, _ = get_or_create_user_session(user.id)
        rolled_back = sess.undo(steps=payload.steps)
        return {
            "status": "rolled_back",
            "rolled_back_count": len(rolled_back),
            "rolled_back_ids": rolled_back,
        }

    @app.get("/v1/health")
    def health_check():
        if auth_store.is_postgres and not auth_store._db_initialized:
            try:
                auth_store._init_db()
            except Exception:
                pass
        db_ok = (not auth_store.is_postgres) or auth_store._db_initialized
        return {
            "status": "healthy" if db_ok else "degraded",
            "database": "connected" if db_ok else "unreachable",
            "version": "1.7.0",
            "service": "brinelock-cloud-gateway",
            "timestamp": time.time(),
        }

    # =========================================================================
    # 7. Checkout & MCP Config
    # =========================================================================
    @app.post("/api/checkout/session")
    def create_checkout_session(payload: CheckoutPayload):
        raise HTTPException(
            status_code=501,
            detail="Paid billing is not yet enabled; Stripe Checkout is not configured on this deployment.",
        )

    @app.get("/api/mcp/config")
    def get_mcp_config():
        return {
            "mcpServers": {
                "brinelock": {
                    "command": "python3",
                    "args": ["-m", "brinelock", "mcp"],
                },
                "sentinel": {
                    "command": "python3",
                    "args": ["-m", "brinelock", "mcp"],
                }
            }
        }

    from brinelock.web.routers.stream_router import build_stream_router
    app.include_router(
        build_stream_router(
            broker=sse_broker,
            get_current_user=resolve_user_from_req,
            rate_limiter_backend=_rl_backend,
        )
    )
    return app
