"""
Agent-Sentinel: Real-Time Web Platform & Commercial Cloud Control Plane

Serves:
1. Public Marketing & Conversion Website (/) with interactive attack simulator
2. Customer Cloud Dashboard (/dashboard) with live activity feed & 1-click approvals
3. API endpoints for API key generation, mock Stripe checkout, simulation, and rollback
"""

from __future__ import annotations
import os
import uuid
import time
from typing import Optional

try:
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import HTMLResponse
    from pydantic import BaseModel
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False
    FastAPI = None
    HTTPException = None
    HTMLResponse = None
    BaseModel = None

from agent_sentinel.vibe import VibeSession, get_default_session
from agent_sentinel.ui.approval_console import ApprovalConsoleManager


class CheckoutPayload(BaseModel):
    plan: str


def create_app(session: Optional[VibeSession] = None):
    if not HAS_FASTAPI:
        raise ImportError(
            "FastAPI and uvicorn are required for the Sentinel web platform. "
            "Install them with `pip install fastapi uvicorn`."
        )

    app = FastAPI(
        title="Agent-Sentinel Commercial Platform",
        description="Deterministic Capability Security, State Diffs & Instant Rollback for AI Agents",
        version="1.3.0",
    )
    active_session = session or get_default_session()
    approval_mgr = ApprovalConsoleManager(authority=active_session.authority)

    templates_dir = os.path.join(os.path.dirname(__file__), "templates")
    landing_path = os.path.join(templates_dir, "landing.html")
    dashboard_path = os.path.join(templates_dir, "dashboard.html")

    # 1. Marketing Landing Page
    @app.get("/", response_class=HTMLResponse)
    def landing_page():
        if os.path.exists(landing_path):
            with open(landing_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>Agent-Sentinel: The Safety Fuse & 1-Click Undo for Autonomous AI Agents</h1>"

    # 2. Customer Dashboard / Control Plane
    @app.get("/dashboard", response_class=HTMLResponse)
    @app.get("/index", response_class=HTMLResponse)
    def dashboard_page():
        if os.path.exists(dashboard_path):
            with open(dashboard_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>Agent-Sentinel Dashboard</h1>"

    # 3. Status API
    @app.get("/api/status")
    def get_status():
        entries = active_session.ledger.get_entries()
        pending = approval_mgr.list_pending()
        return {
            "session": active_session.status(),
            "pending_approvals": [p.to_dict() for p in pending],
            "entries": [e.to_dict() for e in entries],
        }

    # 4. Class C Approvals
    @app.post("/api/approve/{request_id}")
    def approve(request_id: str):
        try:
            token = approval_mgr.approve_request(request_id)
            return {"status": "approved", "hitl_approval_token": token}
        except KeyError:
            raise HTTPException(status_code=404, detail="Request not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/api/reject/{request_id}")
    def reject(request_id: str):
        try:
            approval_mgr.reject_request(request_id)
            return {"status": "rejected"}
        except KeyError:
            raise HTTPException(status_code=404, detail="Request not found")

    # 5. 1-Click Undo
    @app.post("/api/undo")
    def undo():
        rolled_back = active_session.undo(steps=1)
        return {
            "status": "rolled_back",
            "rolled_back_count": len(rolled_back),
            "rolled_back_ids": rolled_back,
        }

    # 5b. R2 Hold Queue Management
    @app.get("/api/held")
    def list_held():
        held_items = active_session.list_held()
        return {
            "held_count": len(held_items),
            "held": [item.to_dict() for item in held_items],
        }

    @app.post("/api/cancel-held/{hold_id}")
    def cancel_held(hold_id: str):
        try:
            active_session.cancel_held(hold_id)
            return {"status": "canceled", "hold_id": hold_id}
        except KeyError:
            raise HTTPException(status_code=404, detail=f"Hold item '{hold_id}' not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # 6. API Key Generator
    @app.post("/api/keys/generate")
    def generate_api_key():
        new_key = f"sentinel_live_{uuid.uuid4().hex[:16]}"
        return {
            "key": new_key,
            "created_at": time.time(),
            "scopes": ["tools:all", "mcp:gateway", "audit:read"],
        }

    # 7. Mock Stripe Checkout Session
    @app.post("/api/checkout/session")
    def create_checkout_session(payload: CheckoutPayload):
        session_id = f"cs_test_{uuid.uuid4().hex[:16]}"
        return {
            "status": "checkout_initialized",
            "session_id": session_id,
            "plan": payload.plan,
            "checkout_url": f"https://checkout.stripe.com/pay/{session_id}",
        }

    # 8. Interactive Landing Page Attack Simulator
    @app.post("/api/simulate/{scenario}")
    def simulate_attack(scenario: str):
        valid_scenarios = ("injection", "env_leak", "file_undo", "class_c", "r2_hold", "honey_tool")
        if scenario not in valid_scenarios:
            raise HTTPException(status_code=400, detail=f"Invalid scenario. Choose from: {valid_scenarios}")

        # Return structured demonstration telemetry for browser simulation
        return {
            "scenario": scenario,
            "simulated": True,
            "intercepted_by": "SentinelGateway",
            "latency_ms": 0.13,
            "timestamp": time.time(),
        }

    # 9. MCP Configuration Generator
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
