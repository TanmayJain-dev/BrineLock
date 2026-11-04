"""
Agent-Sentinel: Real-Time Web Dashboard & Human Approval Server

Provides a FastAPI-powered local web console for real-time monitoring of agent activity,
interactive state diffs, 1-click approvals, and instant rollbacks.
"""

from __future__ import annotations
import os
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


def create_app(session: Optional[VibeSession] = None):
    if not HAS_FASTAPI:
        raise ImportError(
            "FastAPI and uvicorn are required for the Sentinel web console. "
            "Install them with `pip install fastapi uvicorn`."
        )
    app = FastAPI(title="Agent-Sentinel Live Console", version="1.2.0")
    active_session = session or get_default_session()
    approval_mgr = ApprovalConsoleManager(authority=active_session.authority)

    template_path = os.path.join(os.path.dirname(__file__), "templates", "index.html")

    @app.get("/", response_class=HTMLResponse)
    def index():
        if os.path.exists(template_path):
            with open(template_path, "r", encoding="utf-8") as f:
                return f.read()
        return "<h1>Agent-Sentinel Dashboard</h1>"

    @app.get("/api/status")
    def get_status():
        entries = active_session.ledger.get_entries()
        pending = approval_mgr.list_pending()
        return {
            "session": active_session.status(),
            "pending_approvals": [p.to_dict() for p in pending],
            "entries": [e.to_dict() for e in entries],
        }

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

    @app.post("/api/undo")
    def undo():
        rolled_back = active_session.undo(steps=1)
        return {
            "status": "rolled_back",
            "rolled_back_count": len(rolled_back),
            "rolled_back_ids": rolled_back,
        }

    return app
