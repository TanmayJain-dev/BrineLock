"""
BrineLock Real-Time Server-Sent Events (SSE) Telemetry Broker.

Provides strict per-tenant async pub/sub with bounded queues (backpressure-safe)
so blocked attacks, approvals, and latency telemetry stream instantaneously into
the BrineLock Console without polling lag or cross-tenant leaks.
"""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any, AsyncIterator


class EventStreamBroker:
    """Per-tenant async SSE fanout broker with bounded per-subscriber queues."""

    def __init__(self, max_queue_size: int = 64) -> None:
        self.max_queue_size = max_queue_size
        self._subscribers: dict[int, set[asyncio.Queue[dict[str, Any]]]] = {}

    def subscriber_count(self, user_id: int) -> int:
        return len(self._subscribers.get(user_id, set()))

    def subscribe(self, user_id: int) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self.max_queue_size)
        self._subscribers.setdefault(user_id, set()).add(q)
        return q

    def unsubscribe(self, user_id: int, queue: asyncio.Queue[dict[str, Any]]) -> None:
        subs = self._subscribers.get(user_id)
        if not subs:
            return
        subs.discard(queue)
        if not subs:
            self._subscribers.pop(user_id, None)

    def publish(self, user_id: int, event_type: str, payload: dict[str, Any]) -> int:
        """
        Publish an event strictly to subscribers of `user_id`.
        Drops oldest queued message on backpressure so slow tabs never OOM the server.
        Returns number of subscribers notified.
        """
        subs = self._subscribers.get(user_id)
        if not subs:
            return 0
        envelope = {
            "event": event_type,
            "ts": round(time.time(), 3),
            "data": payload,
        }
        delivered = 0
        for q in list(subs):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(envelope)
                delivered += 1
            except asyncio.QueueFull:
                pass
        return delivered

    @staticmethod
    def format_sse(event_type: str, data: dict[str, Any]) -> str:
        return f"event: {event_type}\ndata: {json.dumps(data, separators=(',', ':'), default=str)}\n\n"

    async def stream(self, user_id: int, heartbeat_seconds: float = 15.0) -> AsyncIterator[str]:
        q = self.subscribe(user_id)
        try:
            yield self.format_sse("connected", {"user_id": user_id, "ts": round(time.time(), 3)})
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=heartbeat_seconds)
                    yield self.format_sse(msg["event"], msg["data"])
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            self.unsubscribe(user_id, q)
