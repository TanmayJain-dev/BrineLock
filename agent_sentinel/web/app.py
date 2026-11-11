"""
Agent-Sentinel: Commercial Web Platform, Authentication & Remote Gateway API

Serves:
1. Public Marketing Website (/)
2. Multi-Tenant Customer Dashboard (/dashboard) with user login & registration
3. User Authentication & API Key Management (/api/auth/*, /api/keys/*)
4. Remote Agent Cloud Execution Gateway (/v1/tools/execute, /v1/actions/undo)
"""

from __future__ import annotations
import os
import uuid
import time
from typing import Optional, Any

try:
    from fastapi import FastAPI, HTTPException, Request, Response, Depends, Header
    from fastapi.responses import HTMLResponse, JSONResponse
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

from agent_sentinel.vibe import VibeSession, get_default_session
from agent_sentinel.ui.approval_console import ApprovalConsoleManager
from agent_sentinel.core.exceptions import (
    HumanApprovalRequiredException,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    SentinelError,
)
from agent_sentinel.core.secret_shield import SecretShieldViolationError
from agent_sentinel.web.auth import AuthStore, UserAccount


if HAS_FASTAPI:
    class RegisterPayload(BaseModel):
        email: str
        password: str

    class LoginPayload(BaseModel):
        email: str
        password: str

    class CheckoutPayload(BaseModel):
        plan: str

    class RemoteExecutePayload(BaseModel):
        tool_name: str
        arguments: dict[str, Any] = {}
        session_id: str = "default_session"
        hitl_approval_token: Optional[str] = None

    class RemoteUndoPayload(BaseModel):
        steps: int = 1
else:
    class RegisterPayload:  # type: ignore
        pass

    class LoginPayload:  # type: ignore
        pass

    class CheckoutPayload:  # type: ignore
        pass

    class RemoteExecutePayload:  # type: ignore
        pass

    class RemoteUndoPayload:  # type: ignore
        pass


def create_app(session: Optional[VibeSession] = None):
    if not HAS_FASTAPI:
        raise ImportError("FastAPI is required for the Sentinel web platform.")

    app = FastAPI(
        title="Agent-Sentinel Commercial Cloud Platform",
        description="Deterministic Capability Security, State Diffs & Instant Rollback for AI Agents",
        version="1.3.0",
    )

    auth_store = AuthStore()
    is_serverless = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
    default_ws = "/tmp/sentinel_workspace_default" if is_serverless else "."
    default_session = session or (VibeSession(workspace=default_ws, subject="vibe_developer_agent") if is_serverless else get_default_session())
    user_sessions: dict[int, VibeSession] = {}
    user_approval_mgrs: dict[int, ApprovalConsoleManager] = {}

    templates_dir = os.path.join(os.path.dirname(__file__), "templates")
    landing_path = os.path.join(templates_dir, "landing.html")
    dashboard_path = os.path.join(templates_dir, "dashboard.html")

    def get_or_create_user_session(user_id: int) -> tuple[VibeSession, ApprovalConsoleManager]:
        if user_id not in user_sessions:
            ws = f"/tmp/sentinel_workspace_{user_id}" if is_serverless else os.path.abspath(f"./workspace_user_{user_id}")
            user_sess = VibeSession(workspace=ws, subject=f"user_{user_id}_agent")
            user_sessions[user_id] = user_sess
            user_approval_mgrs[user_id] = ApprovalConsoleManager(authority=user_sess.authority)
        return user_sessions[user_id], user_approval_mgrs[user_id]

    def resolve_user_from_req(request: Request) -> Optional[UserAccount]:
        # Check session cookie
        cookie_token = request.cookies.get("sentinel_session")
        if cookie_token:
            u = auth_store.get_user_by_session(cookie_token)
            if u:
                return u

        # Check Authorization Bearer header
        auth_hdr = request.headers.get("Authorization")
        if auth_hdr and auth_hdr.startswith("Bearer "):
            token_val = auth_hdr.split("Bearer ", 1)[1].strip()
            # Check if it's an API key
            if token_val.startswith("sentinel_live_"):
                return auth_store.get_user_by_api_key(token_val)
            # Check if it's a session token
            return auth_store.get_user_by_session(token_val)
        return None

    # =========================================================================
    # 1. Frontend Web Pages
    # =========================================================================
    @app.get("/", response_class=HTMLResponse)
    def landing_page():
        if os.path.exists(landing_path):
            with open(landing_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>Agent-Sentinel: The Safety Fuse & 1-Click Undo for Autonomous AI Agents</h1>"

    @app.get("/dashboard", response_class=HTMLResponse)
    @app.get("/index", response_class=HTMLResponse)
    def dashboard_page():
        if os.path.exists(dashboard_path):
            with open(dashboard_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>Agent-Sentinel Dashboard</h1>"

    # =========================================================================
    # 2. User Authentication & Account Management
    # =========================================================================
    @app.post("/api/auth/register")
    def register(payload: RegisterPayload, response: Response):
        try:
            user = auth_store.register_user(payload.email, payload.password)
            sess_token = auth_store.create_session(user.id)
            response.set_cookie("sentinel_session", sess_token, httponly=True, max_age=86400 * 30)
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
        response.set_cookie("sentinel_session", sess_token, httponly=True, max_age=86400 * 30)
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
        response.delete_cookie("sentinel_session")
        return {"status": "logged_out"}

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
        # Guest / Demo state - return default seeded account keys so the live key is immediately ready and copyable
        default_user = auth_store.get_user_by_api_key(AuthStore.KNOWN_SEED_KEY)
        default_keys = auth_store.list_api_keys(default_user.id) if default_user else []
        return {
            "authenticated": False,
            "user": default_user.to_dict() if default_user else {"id": 1, "email": "tanmay@agent-sentinel.dev", "plan": "pro", "created_at": time.time()},
            "api_keys": default_keys or [{"key": AuthStore.KNOWN_SEED_KEY, "label": "Tanmay Live Primary Key"}],
            "primary_api_key": AuthStore.KNOWN_SEED_KEY,
        }

    @app.post("/api/keys/generate")
    def generate_api_key(request: Request):
        user = resolve_user_from_req(request)
        if not user:
            default_user = auth_store.get_user_by_api_key(AuthStore.KNOWN_SEED_KEY)
            user_id = default_user.id if default_user else 1
        else:
            user_id = user.id
        new_key = auth_store.create_api_key(user_id, label=f"Key {time.strftime('%Y-%m-%d %H:%M')}")
        return {
            "key": new_key,
            "created_at": time.time(),
            "scopes": ["tools:all", "mcp:gateway", "audit:read"],
        }

    # =========================================================================
    # 3. Status & Approvals Dashboard APIs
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
        return {
            "session": sess.status(),
            "pending_approvals": [p.to_dict() for p in pending],
            "entries": [e.to_dict() for e in entries],
            "user": user.to_dict() if user else None,
        }

    @app.post("/api/approve/{request_id}")
    def approve(request_id: str, request: Request):
        user = resolve_user_from_req(request)
        if user:
            _, app_mgr = get_or_create_user_session(user.id)
        else:
            app_mgr = ApprovalConsoleManager(authority=default_session.authority)

        try:
            token = app_mgr.approve_request(request_id)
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

    @app.post("/api/demo/seed")
    def seed_demo_activity(request: Request):
        """
        1-Click Interactive Demo Seeder: Populates realistic agent activity,
        a broken edit ready for 1-click Undo, and a Class C approval card.
        """
        user = resolve_user_from_req(request)
        if user:
            sess, app_mgr = get_or_create_user_session(user.id)
        else:
            sess = default_session
            app_mgr = ApprovalConsoleManager(authority=default_session.authority)

        # 1. Action 1: Initial safe commit
        sess.run("write_file", path="app.py", content="# Production API v1.0\nimport os\nprint('Server online')\n")
        # 2. Action 2: Broken code overwrite for 1-click undo testing
        sess.run("write_file", path="app.py", content="# Accidental Buggy Edit\nraise SystemExit('Database connection pool exhausted')\n")
        # 3. Action 3: Queue a realistic Class C pending approval
        app_mgr.queue_request(
            tool_name="send_external_refund",
            arguments={"customer_id": 1042, "amount": 450.00, "reason": "Damaged goods in transit"},
            state_diff={"diff_summary": "API Preview: POST https://api.stripe.com/v1/refunds (Amount: $450.00, Customer: #1042)"},
            agent_id="cursor_composer_worker",
        )
        return {
            "status": "success",
            "message": "Generated 2 committed actions and 1 pending Class C approval ready to test!",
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
        try:
            sess.cancel_held(hold_id)
            return {"status": "canceled", "hold_id": hold_id}
        except KeyError:
            raise HTTPException(status_code=404, detail=f"Hold item '{hold_id}' not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # =========================================================================
    # 4. Remote Cloud Gateway API (For External Agents & Clients)
    # =========================================================================
    @app.post("/v1/tools/execute")
    def remote_execute_tool(payload: RemoteExecutePayload, request: Request):
        """
        Remote endpoint for autonomous agents running in Cursor, LangGraph, or Python scripts.
        """
        user = resolve_user_from_req(request)
        if not user:
            raise HTTPException(
                status_code=401,
                detail="Unauthorized: Valid Sentinel API Key (Bearer sentinel_live_...) required."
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
            }
        except HumanApprovalRequiredException as e:
            # Queue in this user's approval console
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
            "version": "1.3.0",
            "service": "agent-sentinel-cloud-gateway",
            "timestamp": time.time(),
        }

    # =========================================================================
    # 5. Marketing Simulator & MCP Config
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

    @app.post("/api/simulate/{scenario}")
    def simulate_attack(scenario: str):
        valid_scenarios = ("injection", "env_leak", "file_undo", "class_c", "r2_hold", "honey_tool")
        if scenario not in valid_scenarios:
            raise HTTPException(status_code=400, detail=f"Invalid scenario. Choose from: {valid_scenarios}")

        return {
            "scenario": scenario,
            "simulated": True,
            "intercepted_by": "SentinelGateway",
            "latency_ms": 0.13,
            "timestamp": time.time(),
        }

    @app.get("/api/mcp/config")
    def get_mcp_config():
        return {
            "mcpServers": {
                "sentinel": {
                    "command": "python3",
                    "args": ["-m", "agent_sentinel", "mcp"],
                }
            }
        }

    return app
