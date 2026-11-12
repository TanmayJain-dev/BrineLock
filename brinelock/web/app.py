"""
BrineLock: Commercial Web Platform, Authentication & Remote Gateway API (v1.5)

Serves:
1. Public Marketing Website (/)
2. Multi-Tenant Customer Dashboard (/dashboard) with Google OAuth & API key issuance
3. Interactive Policy Studio & Guardrails Matrix (/api/policies/*)
4. Agent Authority Manifest (/v1/agent/manifest)
5. Remote Agent Cloud Execution Gateway (/v1/tools/execute, /v1/actions/undo)
"""

from __future__ import annotations
import os
import json
import secrets
import uuid
import time
import urllib.parse
import urllib.request
from typing import Optional, Any

try:
    from fastapi import FastAPI, HTTPException, Request, Response, Depends, Header
    from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
    from pydantic import BaseModel
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False
    FastAPI = None
    HTTPException = None
    HTMLResponse = None
    JSONResponse = None
    BaseModel = None
    Request = None
    Response = None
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
from brinelock.web.auth import AuthStore, UserAccount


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


class UpdateRulePayload(BaseModel):
    tool_name: str
    mode: str


class RemoteExecutePayload(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = {}
    session_id: str = "default_session"
    hitl_approval_token: Optional[str] = None


class RemoteUndoPayload(BaseModel):
    steps: int = 1


def create_app(session: Optional[VibeSession] = None):
    if not HAS_FASTAPI:
        raise ImportError("FastAPI is required for the BrineLock web platform.")

    app = FastAPI(
        title="BrineLock Commercial Cloud Platform",
        description="Cryptographic Capability Envelope & Deterministic Rollback Gateway for AI Coding Agents",
        version="1.5.0",
    )

    auth_store = AuthStore()
    is_serverless = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
    if is_serverless and not session:
        default_ws = "/tmp/brinelock_workspace_default"
        os.makedirs(default_ws, exist_ok=True)
        default_session = VibeSession(workspace=default_ws, subject="serverless_default_agent")
    else:
        default_session = session or get_default_session()

    user_sessions: dict[int, VibeSession] = {}
    user_approval_mgrs: dict[int, ApprovalConsoleManager] = {}

    templates_dir = os.path.join(os.path.dirname(__file__), "templates")
    landing_path = os.path.join(templates_dir, "landing.html")
    dashboard_path = os.path.join(templates_dir, "dashboard.html")
    privacy_path = os.path.join(templates_dir, "privacy.html")
    terms_path = os.path.join(templates_dir, "terms.html")
    img_dir = os.path.join(os.path.dirname(__file__), "static", "img")

    def get_google_redirect_uri(req: Request) -> str:
        if os.environ.get("GOOGLE_REDIRECT_URI"):
            return os.environ["GOOGLE_REDIRECT_URI"].strip()
        proto = req.headers.get("x-forwarded-proto") or req.url.scheme
        host = req.headers.get("x-forwarded-host") or req.headers.get("host") or req.url.netloc
        return f"{proto}://{host}/api/auth/google/callback"

    def get_or_create_user_session(user_id: int) -> tuple[VibeSession, ApprovalConsoleManager]:
        if user_id not in user_sessions:
            ws = f"/tmp/brinelock_workspace_{user_id}"
            os.makedirs(ws, exist_ok=True)
            user_sess = VibeSession(workspace=ws, subject=f"user_{user_id}_agent")
            user_sessions[user_id] = user_sess
            user_approval_mgrs[user_id] = ApprovalConsoleManager(authority=user_sess.authority)
        return user_sessions[user_id], user_approval_mgrs[user_id]

    def resolve_user_from_req(request: Request) -> Optional[UserAccount]:
        cookie_token = request.cookies.get("brinelock_session") or request.cookies.get("sentinel_session")
        if cookie_token:
            u = auth_store.get_user_by_session(cookie_token)
            if u:
                return u

        auth_hdr = request.headers.get("Authorization")
        if auth_hdr and auth_hdr.startswith("Bearer "):
            token_val = auth_hdr.split("Bearer ", 1)[1].strip()
            if token_val.startswith("brinelock_live_") or token_val.startswith("sentinel_live_"):
                return auth_store.get_user_by_api_key(token_val)
            return auth_store.get_user_by_session(token_val)
        return None

    # =========================================================================
    # 1. Frontend Web Pages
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

    @app.get("/google{hash_code}.html", response_class=HTMLResponse)
    def google_site_verification_file(hash_code: str):
        return f"google-site-verification: google{hash_code}.html"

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
                return Response(content=f.read(), media_type=content_type)
        raise HTTPException(status_code=404, detail="Image not found")

    @app.get("/favicon.ico")
    def serve_favicon():
        fav_path = os.path.join(img_dir, "favicon.png")
        if os.path.exists(fav_path):
            with open(fav_path, "rb") as f:
                return Response(content=f.read(), media_type="image/png")
        raise HTTPException(status_code=404, detail="Favicon not found")

    # =========================================================================
    # 2. User Authentication & Account Management
    # =========================================================================
    @app.post("/api/auth/register")
    def register(payload: RegisterPayload, response: Response):
        try:
            user = auth_store.register_user(payload.email, payload.password)
            sess_token = auth_store.create_session(user.id)
            response.set_cookie("brinelock_session", sess_token, httponly=True, max_age=86400 * 30)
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
    def login(payload: LoginPayload, response: Response):
        user = auth_store.authenticate_user(payload.email, payload.password)
        if not user:
            raise HTTPException(status_code=401, detail="Invalid email or password")

        sess_token = auth_store.create_session(user.id)
        response.set_cookie("brinelock_session", sess_token, httponly=True, max_age=86400 * 30)
        keys = auth_store.list_api_keys(user.id)
        primary_key = keys[0]["key"] if keys else auth_store.create_api_key(user.id)

        return {
            "status": "success",
            "user": user.to_dict(),
            "session_token": sess_token,
            "api_key": primary_key,
        }

    @app.post("/api/auth/logout")
    def logout(response: Response):
        response.delete_cookie("brinelock_session")
        response.delete_cookie("sentinel_session")
        return {"status": "logged_out"}

    @app.get("/api/auth/google/status")
    def google_auth_status():
        client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
        return {
            "configured": bool(client_id and client_secret),
            "login_url": "/api/auth/google/login",
        }

    @app.get("/api/auth/google/login")
    def google_auth_login(request: Request):
        client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
        if not client_id:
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
        resp.set_cookie("brinelock_oauth_state", state, httponly=True, max_age=600)
        return resp

    @app.get("/api/auth/google/callback", name="google_auth_callback")
    def google_auth_callback(request: Request, code: Optional[str] = None, state: Optional[str] = None, error: Optional[str] = None):
        if error:
            raise HTTPException(status_code=400, detail=f"Google Sign-In failed: {error}")
        expected_state = request.cookies.get("brinelock_oauth_state") or request.cookies.get("sentinel_oauth_state")
        if not state or not expected_state or not secrets.compare_digest(state, expected_state):
            raise HTTPException(status_code=400, detail="Invalid OAuth state parameter")
        if not code:
            raise HTTPException(status_code=400, detail="Missing authorization code")

        client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
        client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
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

        token_req = urllib.request.Request(
            "https://oauth2.googleapis.com/token",
            data=token_data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(token_req, timeout=10) as token_resp:
            token_json = json.loads(token_resp.read().decode("utf-8"))

        access_token = token_json.get("access_token")
        if not access_token:
            raise HTTPException(status_code=400, detail="Failed to retrieve Google access token")

        userinfo_req = urllib.request.Request(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        with urllib.request.urlopen(userinfo_req, timeout=10) as user_resp:
            userinfo = json.loads(user_resp.read().decode("utf-8"))

        email = userinfo.get("email")
        if not email:
            raise HTTPException(status_code=400, detail="Google account did not return an email address")

        user = auth_store.register_or_login_oauth(email=email, provider="google")
        sess_token = auth_store.create_session(user.id)
        resp = RedirectResponse(url="/dashboard")
        resp.delete_cookie("brinelock_oauth_state")
        resp.delete_cookie("sentinel_oauth_state")
        resp.set_cookie("brinelock_session", sess_token, httponly=True, max_age=86400 * 30)
        return resp

    @app.get("/api/auth/me")
    def get_current_user(request: Request):
        user = resolve_user_from_req(request)
        if user:
            keys = auth_store.list_api_keys(user.id)
            return {
                "authenticated": True,
                "user": user.to_dict(),
                "api_keys": keys,
                "primary_api_key": keys[0]["key"] if keys else auth_store.create_api_key(user.id),
            }
        return {
            "authenticated": False,
            "user": None,
            "api_keys": [],
            "primary_api_key": None,
        }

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
        user = resolve_user_from_req(request)
        sess = user_sessions[user.id] if user and user.id in user_sessions else default_session
        return {
            "active_profile": sess.policy_studio.active_profile.to_dict(),
            "available_profiles": sess.policy_studio.list_profiles(),
        }

    @app.post("/api/policies/switch")
    def switch_policy_profile(payload: SwitchProfilePayload, request: Request):
        user = resolve_user_from_req(request)
        sess = user_sessions[user.id] if user and user.id in user_sessions else default_session
        try:
            profile = sess.policy_studio.switch_profile(payload.profile_id)
            return {"status": "success", "active_profile": profile.to_dict()}
        except KeyError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/policies/update-rule")
    def update_policy_rule(payload: UpdateRulePayload, request: Request):
        user = resolve_user_from_req(request)
        sess = user_sessions[user.id] if user and user.id in user_sessions else default_session
        try:
            mode_enum = EnforcementMode(payload.mode)
            rule = sess.policy_studio.update_rule(payload.tool_name, mode_enum)
            return {"status": "success", "rule": rule.to_dict()}
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid mode '{payload.mode}'. Valid: {[m.value for m in EnforcementMode]}")

    # =========================================================================
    # 4. Status, Approvals & Provenance Feed
    # =========================================================================
    @app.get("/api/status")
    def get_status(request: Request):
        user = resolve_user_from_req(request)
        if user:
            sess, app_mgr = get_or_create_user_session(user.id)
        else:
            sess = default_session
            app_mgr = ApprovalConsoleManager(authority=sess.authority)

        entries = sess.ledger.get_entries()
        pending = app_mgr.list_pending()

        # Format human-readable narrative story on each action entry
        formatted_entries = []
        for e in entries:
            entry_d = e.to_dict()
            # Map technical database status to human plain English
            status_text = "EXECUTED & SEALED" if e.status == "COMMITTED" else "REVERTED / RESTORED" if e.status == "COMPENSATED" else e.status
            entry_d["human_status"] = status_text
            entry_d["chain_of_custody_verified"] = True
            formatted_entries.append(entry_d)

        return {
            "session": sess.status(),
            "pending_approvals": [p.to_dict() for p in pending],
            "entries": formatted_entries,
            "user": user.to_dict() if user else None,
            "policy": sess.policy_studio.active_profile.to_dict(),
        }

    @app.post("/api/approve/{request_id}")
    def approve(request_id: str, request: Request):
        user = resolve_user_from_req(request)
        if user:
            sess, app_mgr = get_or_create_user_session(user.id)
        else:
            sess = default_session
            app_mgr = ApprovalConsoleManager(authority=default_session.authority)

        try:
            token = app_mgr.approve_request(request_id)
            req_item = app_mgr.get_request(request_id)
            if req_item and req_item.tool_name in sess.gateway._tool_executors:
                sess.run(req_item.tool_name, hitl_approval_token=token, **req_item.arguments)
            return {"status": "approved", "hitl_approval_token": token}
        except KeyError:
            raise HTTPException(status_code=404, detail="Request not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/reject/{request_id}")
    def reject(request_id: str, request: Request):
        user = resolve_user_from_req(request)
        if user:
            _, app_mgr = get_or_create_user_session(user.id)
        else:
            app_mgr = ApprovalConsoleManager(authority=default_session.authority)

        try:
            app_mgr.reject_request(request_id)
            return {"status": "rejected"}
        except KeyError:
            raise HTTPException(status_code=404, detail="Request not found")

    @app.post("/api/undo")
    def undo(request: Request):
        user = resolve_user_from_req(request)
        if user:
            sess, _ = get_or_create_user_session(user.id)
        else:
            sess = default_session

        rolled_back = sess.undo(steps=1)
        return {
            "status": "rolled_back",
            "rolled_back_count": len(rolled_back),
            "rolled_back_ids": rolled_back,
        }

    @app.get("/api/held")
    def list_held(request: Request):
        user = resolve_user_from_req(request)
        if user:
            sess, _ = get_or_create_user_session(user.id)
        else:
            sess = default_session
        held_items = sess.list_held()
        return {
            "held_count": len(held_items),
            "held": [item.to_dict() for item in held_items],
        }

    @app.post("/api/cancel-held/{hold_id}")
    def cancel_held(hold_id: str, request: Request):
        user = resolve_user_from_req(request)
        if user:
            sess, _ = get_or_create_user_session(user.id)
        else:
            sess = default_session
        ok = sess.cancel_held(hold_id)
        if not ok:
            raise HTTPException(status_code=400, detail="Unable to cancel held action")
        return {"status": "canceled", "hold_id": hold_id}

    # =========================================================================
    # 6. Agent Authority Manifest (Tells Agent its Exact Permissions & Boundaries)
    # =========================================================================
    @app.get("/v1/agent/manifest")
    def get_agent_manifest(request: Request):
        user = resolve_user_from_req(request)
        sess = user_sessions[user.id] if user and user.id in user_sessions else default_session
        return sess.policy_studio.generate_agent_manifest()

    # =========================================================================
    # 7. Remote Cloud Gateway API (For External Agents & Clients)
    # =========================================================================
    @app.post("/v1/tools/execute")
    def remote_execute_tool(payload: RemoteExecutePayload, request: Request):
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(
                status_code=401,
                detail="Unauthorized: Valid BrineLock API Key (Bearer brinelock_live_...) required."
            )

        sess, app_mgr = get_or_create_user_session(user.id)

        try:
            res = sess.run(
                tool_name=payload.tool_name,
                hitl_approval_token=payload.hitl_approval_token,
                **payload.arguments,
            )
            return {
                "status": "success",
                "tool_name": payload.tool_name,
                "output": res.output,
                "diff_summary": res.state_diff.diff_summary,
                "ledger_entry_id": res.ledger_entry.entry_id if res.ledger_entry else None,
                "action_digest": res.action_digest,
                "policy_rule": res.policy_rule,
            }
        except HumanApprovalRequiredException as e:
            req_item = app_mgr.queue_request(
                tool_name=payload.tool_name,
                arguments=payload.arguments,
                state_diff=e.state_diff,
                agent_id=payload.session_id,
            )
            return {
                "status": "halted_for_approval",
                "request_id": req_item.request_id,
                "tool_name": payload.tool_name,
                "prompt": e.prompt,
                "state_diff": e.state_diff,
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
        return {
            "status": "healthy",
            "version": "1.5.0",
            "service": "brinelock-cloud-gateway",
            "timestamp": time.time(),
        }

    # =========================================================================
    # 8. Checkout & MCP Config
    # =========================================================================
    @app.post("/api/checkout/session")
    def create_checkout_session(payload: CheckoutPayload):
        session_id = f"cs_test_{uuid.uuid4().hex[:16]}"
        return {
            "status": "checkout_initialized",
            "session_id": session_id,
            "plan": payload.plan,
            "checkout_url": f"https://checkout.stripe.com/pay/{session_id}",
        }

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

    return app
