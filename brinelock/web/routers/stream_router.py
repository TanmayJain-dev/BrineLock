"""Modular FastAPI router for BrineLock v1.7 SSE telemetry and capability introspection."""
from __future__ import annotations

from typing import Callable, Optional

from brinelock.web.sse_stream import EventStreamBroker


def build_stream_router(
    broker: EventStreamBroker,
    get_current_user: Callable,
    rate_limiter_backend: str = "sqlite_wal",
):
    """Build a FastAPI APIRouter for /api/stream/events and /api/v1.7/capabilities."""
    from fastapi import APIRouter, Request
    from fastapi.responses import JSONResponse, StreamingResponse

    router = APIRouter(tags=["brinelock-v1.7-stream"])

    @router.get("/api/stream/events")
    async def stream_events(request: Request):
        user = get_current_user(request)
        if not user:
            return JSONResponse(status_code=401, content={"detail": "Authentication required for live event stream."})
        return StreamingResponse(
            broker.stream(user.id),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @router.get("/api/v1.7/capabilities")
    async def v17_capabilities():
        return {
            "version": "1.7.0",
            "rate_limiter_backend": rate_limiter_backend,
            "shields": [
                "pcre_ast_verifier",
                "mcp_manifest_pinning",
                "unicode_echoleak_sanitizer",
                "dns_pinned_egress",
                "behavioral_circuit_breaker",
                "neon_shadow_sql",
                "soc2_sarif_compliance_bundle",
                "cli_doctor",
            ],
            "sse_stream_endpoint": "/api/stream/events",
        }

    return router
