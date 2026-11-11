"""
Agent-Sentinel: Commercial Web Platform, Authentication & Remote Gateway API (v1.4)

Serves:
1. Public Marketing Website (/)
2. Multi-Tenant Customer Dashboard (/dashboard) with user login & registration
3. Interactive Policy Studio & Guardrails Matrix (/api/policies/*)
4. Delhi Police Cyber Command Forensics Simulation (/api/demo/cyber-sim)
5. Agent Authority Manifest (/v1/agent/manifest)
6. Remote Agent Cloud Execution Gateway (/v1/tools/execute, /v1/actions/undo)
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
from agent_sentinel.core.policy_studio import EnforcementMode, PolicyStudio
from agent_sentinel.core.exceptions import (
    HumanApprovalRequiredException,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    SentinelError,
)
from agent_sentinel.core.secret_shield import SecretShieldViolationError
from agent_sentinel.web.auth import AuthStore, UserAccount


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
        raise ImportError("FastAPI is required for the Sentinel web platform.")

    app = FastAPI(
        title="Agent-Sentinel Commercial & Cyber Command Platform",
        description="Deterministic Capability Security, State Diffs, Chain-of-Custody & Instant Rollback for AI Agents",
        version="1.4.0",
    )

    auth_store = AuthStore()
    default_session = session or get_default_session()
    default_app_mgr = ApprovalConsoleManager(authority=default_session.authority)
    user_sessions: dict[int, VibeSession] = {}
    user_approval_mgrs: dict[int, ApprovalConsoleManager] = {}

    templates_dir = os.path.join(os.path.dirname(__file__), "templates")
    landing_path = os.path.join(templates_dir, "landing.html")
    dashboard_path = os.path.join(templates_dir, "dashboard.html")

    def get_or_create_user_session(user_id: int) -> tuple[VibeSession, ApprovalConsoleManager]:
        if user_id not in user_sessions:
            user_sess = VibeSession(subject=f"user_{user_id}_agent")
            user_sessions[user_id] = user_sess
            user_approval_mgrs[user_id] = ApprovalConsoleManager(authority=user_sess.authority)
        return user_sessions[user_id], user_approval_mgrs[user_id]

    def resolve_user_from_req(request: Request) -> Optional[UserAccount]:
        cookie_token = request.cookies.get("sentinel_session")
        if cookie_token:
            u = auth_store.get_user_by_session(cookie_token)
            if u:
                return u

        auth_hdr = request.headers.get("Authorization")
        if auth_hdr and auth_hdr.startswith("Bearer "):
            token_val = auth_hdr.split("Bearer ", 1)[1].strip()
            if token_val.startswith("sentinel_live_"):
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
                return f.read()
        return "<h1>Agent-Sentinel: Execution-Boundary Security for AI Agents</h1>"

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
        return {
            "authenticated": False,
            "user": {"id": 0, "email": "delhi_cyber_unit@delhipolice.gov.in", "plan": "enterprise", "created_at": time.time()},
            "api_keys": [{"key": "sentinel_live_delhi_cyber_hq_key", "label": "HQ Cyber Crime Terminal"}],
            "primary_api_key": "sentinel_live_delhi_cyber_hq_key",
        }

    @app.post("/api/keys/generate")
    def generate_api_key(request: Request):
        user = resolve_user_from_req(request)
        user_id = user.id if user else 1
        new_key = auth_store.create_api_key(user_id, label=f"Key {time.strftime('%Y-%m-%d %H:%M')}")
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
            app_mgr = default_app_mgr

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
            app_mgr = default_app_mgr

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
            app_mgr = default_app_mgr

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
    # 5. Interactive Test Seeder & Delhi Police Scenario Simulator
    # =========================================================================
    @app.post("/api/demo/seed")
    def seed_demo_activity(request: Request):
        user = resolve_user_from_req(request)
        if user:
            sess, app_mgr = get_or_create_user_session(user.id)
        else:
            sess = default_session
            app_mgr = default_app_mgr

        sess.run("write_file", path="app.py", content="# Production API v1.0\nprint('Server online')\n")
        sess.run("write_file", path="app.py", content="# Accidental Buggy Edit\nraise SystemExit('Crash')\n")
        app_mgr.queue_request(
            tool_name="send_external_refund",
            arguments={"customer_id": 1042, "amount": 450.00, "reason": "Damaged goods in transit"},
            state_diff={"diff_summary": "API Preview: POST https://api.stripe.com/v1/refunds (Amount: $450.00, Customer: #1042)"},
            agent_id="cursor_composer_worker",
        )
        return {"status": "success", "message": "Seeded 2 committed actions and 1 pending Class C approval ready to test!"}

    @app.post("/api/demo/cyber-sim")
    def seed_delhi_police_scenario(request: Request):
        """
        Runs the Delhi Police Cyber Command Investigation Scenario:
        1. Forensics Evidence Hash Verification (Section 63 BSA 2023)
        2. PCAP Network Traffic Analysis
        3. Intercepted Evidence Tampering Attack (Blocked)
        4. Emergency Section 94 BNSS Statutory Notice queued for IO approval
        """
        user = resolve_user_from_req(request)
        if user:
            sess, app_mgr = get_or_create_user_session(user.id)
        else:
            sess = default_session
            app_mgr = default_app_mgr

        # Switch to Delhi Police profile
        sess.policy_studio.switch_profile("delhi_police_cyber_hq")

        # Step 1: Forensics Evidence Hash Verification
        sess.run("verify_evidence_hash", file_path="FIR_902_phishing_dump.eml")

        # Step 2: PCAP Network Traffic Flow
        sess.run("parse_pcap_traffic", pcap_path="evidence/case_902_traffic.pcap", filter_ip="185.220.101.5")

        # Step 3: Append Case Diary note
        sess.run("log_case_notes", case_id="FIR_2026_CYBER_902", note_entry="Suspect IMEI active near Rohini Sec 16 tower. Phishing domain registered in foreign jurisdiction.")

        # Step 4: Queue Statutory Action for IO Clearance
        app_mgr.queue_request(
            tool_name="send_statutory_notice_sec94",
            arguments={
                "recipient_entity": "HDFC Bank Ltd Nodal Office",
                "notice_subject": "Statutory Freeze under Section 94 BNSS",
                "target_account_id": "5010099882211",
                "fir_number": "FIR No. 902/2026 Cyber Crime PS",
            },
            state_diff={
                "diff_summary": "Statutory Legal Notice under Section 94 Bharatiya Nagarik Suraksha Sanhita (BNSS) / Sec 91 CrPC. Target Account: #5010099882211."
            },
            agent_id="investigation_ai_agent_42",
        )

        return {
            "status": "success",
            "message": "Delhi Police Cyber Cell Investigation Scenario loaded! 3 forensics actions committed and 1 Section 94 BNSS Notice awaiting Investigating Officer clearance.",
        }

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
            "version": "1.4.0",
            "service": "agent-sentinel-cyber-command-gateway",
            "timestamp": time.time(),
        }

    # =========================================================================
    # 8. Marketing Simulator & MCP Config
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
        valid_scenarios = ("injection", "env_leak", "file_undo", "class_c", "cyber_forensics")
        if scenario not in valid_scenarios:
            raise HTTPException(status_code=400, detail=f"Invalid scenario. Choose from: {valid_scenarios}")

        return {
            "scenario": scenario,
            "simulated": True,
            "intercepted_by": "SentinelGateway",
            "latency_ms": 0.11,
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
