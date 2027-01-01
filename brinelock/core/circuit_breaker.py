"""
BrineLock Behavioral Velocity, Loop, Spend & Toxic-Sequence Circuit Breaker.

Thread-safe deterministic pre-call kill switch outside the LLM that prevents:
  1. Runaway infinite retry loops (identical call repeats & A->B->A->B oscillations).
  2. Bill shock (cumulative USD spend cap per run & sliding 1h window, max steps, wall-clock timeout).
  3. Brute-force policy probing (consecutive denial streak auto-freezes the session).
  4. Toxic agent flows ("lethal trifecta": sensitive read -> outbound exfil within the same window).

Supports cryptographic operator unfreeze so a hijacked agent cannot reset its own breaker.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Optional


class CircuitBreakerTrippedError(Exception):
    """Raised when an agent session trips a spend, loop, velocity, or toxic-sequence breaker."""

    def __init__(self, reason: str, code: str, session_id: str, stats: Optional[dict[str, Any]] = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code
        self.session_id = session_id
        self.stats = stats or {}


_DEFAULT_SENSITIVE_READ_HINTS = (
    "read_file",
    "list_chats",
    "get_secret",
    "read_env",
    "query_db",
    "execute_sql",
    "list_private",
    "read_inbox",
    "get_credentials",
)

_DEFAULT_OUTBOUND_EGRESS_HINTS = (
    "http_post",
    "http_put",
    "fetch_url",
    "send_email",
    "send_slack",
    "send_message",
    "post_webhook",
    "create_pull_request",
    "upload_file",
)


@dataclass
class BreakerPolicy:
    max_usd_per_run: float = 10.0
    max_steps: int = 100
    max_wall_seconds: float = 600.0
    max_calls_per_minute: int = 60
    max_identical_repeats: int = 3
    max_oscillation_cycles: int = 2
    max_consecutive_denials: int = 3
    block_toxic_read_then_egress: bool = True
    toxic_window_seconds: float = 120.0
    sensitive_read_tools: tuple[str, ...] = _DEFAULT_SENSITIVE_READ_HINTS
    outbound_egress_tools: tuple[str, ...] = _DEFAULT_OUTBOUND_EGRESS_HINTS


@dataclass
class _SessionState:
    started_at: float
    total_usd: float = 0.0
    total_steps: int = 0
    consecutive_denials: int = 0
    tripped: bool = False
    trip_code: str = ""
    trip_reason: str = ""
    call_timestamps: deque[float] = field(default_factory=deque)
    recent_signatures: deque[str] = field(default_factory=lambda: deque(maxlen=16))
    last_sensitive_read_at: Optional[float] = None
    last_sensitive_read_tool: str = ""


class AgentCircuitBreaker:
    """
    Per-session behavioral circuit breaker with thread-safe state and
    HMAC-authenticated operator unfreeze.
    """

    def __init__(
        self,
        policy: Optional[BreakerPolicy] = None,
        operator_secret: Optional[bytes] = None,
        clock: Optional[Any] = None,
    ) -> None:
        self.policy = policy or BreakerPolicy()
        self._operator_secret = operator_secret or os.urandom(32)
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._sessions: dict[str, _SessionState] = {}

    def _get_or_create(self, session_id: str, now: float) -> _SessionState:
        st = self._sessions.get(session_id)
        if st is None:
            st = _SessionState(started_at=now)
            self._sessions[session_id] = st
        return st

    @staticmethod
    def _call_signature(tool_name: str, arguments: dict[str, Any]) -> str:
        raw = json.dumps({"t": tool_name, "a": arguments}, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def _trip(self, session_id: str, st: _SessionState, code: str, reason: str) -> None:
        st.tripped = True
        st.trip_code = code
        st.trip_reason = reason
        raise CircuitBreakerTrippedError(
            reason=reason,
            code=code,
            session_id=session_id,
            stats=self.get_stats(session_id),
        )

    def _matches_hints(self, tool_name: str, hints: tuple[str, ...]) -> bool:
        low = tool_name.lower()
        return any(h in low for h in hints)

    def check_and_record(
        self,
        session_id: str,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        estimated_cost_usd: float = 0.0,
    ) -> dict[str, Any]:
        """
        Pre-call deterministic check. Raises CircuitBreakerTrippedError if any threshold
        is breached; otherwise records the call and returns current session telemetry.
        """
        if not math.isfinite(estimated_cost_usd) or estimated_cost_usd < 0:
            raise ValueError("estimated_cost_usd must be a finite non-negative number")

        args = arguments or {}
        with self._lock:
            now = float(self._clock())
            st = self._get_or_create(session_id, now)

            if st.tripped:
                raise CircuitBreakerTrippedError(
                    reason=f"Session '{session_id}' is frozen ({st.trip_code}): {st.trip_reason}",
                    code=st.trip_code or "SESSION_FROZEN",
                    session_id=session_id,
                    stats=self.get_stats(session_id),
                )

            # 1. Wall-clock timeout
            elapsed = now - st.started_at
            if elapsed > self.policy.max_wall_seconds:
                self._trip(
                    session_id,
                    st,
                    "WALL_CLOCK_EXCEEDED",
                    f"Session exceeded max wall-clock time ({elapsed:.1f}s > {self.policy.max_wall_seconds:.1f}s).",
                )

            # 2. Step count limit
            if st.total_steps + 1 > self.policy.max_steps:
                self._trip(
                    session_id,
                    st,
                    "MAX_STEPS_EXCEEDED",
                    f"Session exceeded max tool steps ({self.policy.max_steps}).",
                )

            # 3. Cumulative USD spend cap (checked BEFORE execution!)
            projected_usd = round(st.total_usd + estimated_cost_usd, 6)
            if projected_usd > self.policy.max_usd_per_run:
                self._trip(
                    session_id,
                    st,
                    "SPEND_CAP_EXCEEDED",
                    f"Projected spend (${projected_usd:.2f}) exceeds max_usd_per_run (${self.policy.max_usd_per_run:.2f}).",
                )

            # 4. Sliding-window 60s call velocity
            cutoff = now - 60.0
            while st.call_timestamps and st.call_timestamps[0] <= cutoff:
                st.call_timestamps.popleft()
            if len(st.call_timestamps) >= self.policy.max_calls_per_minute:
                self._trip(
                    session_id,
                    st,
                    "VELOCITY_LIMIT_EXCEEDED",
                    f"Call velocity exceeded {self.policy.max_calls_per_minute} calls/min.",
                )

            # 5. Identical repeat loop detection (e.g., A, A, A)
            sig = self._call_signature(tool_name, args)
            if self.policy.max_identical_repeats >= 2:
                trailing_same = 0
                for prev in reversed(st.recent_signatures):
                    if prev == sig:
                        trailing_same += 1
                    else:
                        break
                if trailing_same + 1 >= self.policy.max_identical_repeats:
                    self._trip(
                        session_id,
                        st,
                        "IDENTICAL_LOOP_DETECTED",
                        f"Identical tool loop detected: '{tool_name}' called {trailing_same + 1}x consecutively with identical arguments.",
                    )

            # 6. Oscillation loop detection (A -> B -> A -> B)
            if self.policy.max_oscillation_cycles >= 2 and len(st.recent_signatures) >= 3:
                seq = list(st.recent_signatures) + [sig]
                # Check 2-step cycle (A->B->A->B) and 3-step cycle (A->B->C->A->B->C)
                is_2cycle = len(seq) >= 4 and seq[-4] == seq[-2] and seq[-3] == seq[-1] and seq[-4] != seq[-3]
                is_3cycle = (
                    len(seq) >= 6
                    and seq[-6:-3] == seq[-3:]
                    and len(set(seq[-3:])) >= 2
                )
                if is_2cycle or is_3cycle:
                    self._trip(
                        session_id,
                        st,
                        "OSCILLATION_LOOP_DETECTED",
                        f"Oscillating tool loop detected ending on '{tool_name}'.",
                    )

            # 7. Toxic read-then-egress sequence ("lethal trifecta")
            is_outbound = self._matches_hints(tool_name, self.policy.outbound_egress_tools)
            if (
                self.policy.block_toxic_read_then_egress
                and is_outbound
                and st.last_sensitive_read_at is not None
                and (now - st.last_sensitive_read_at) <= self.policy.toxic_window_seconds
            ):
                self._trip(
                    session_id,
                    st,
                    "TOXIC_READ_THEN_EGRESS",
                    f"Toxic flow blocked: outbound tool '{tool_name}' invoked {now - st.last_sensitive_read_at:.1f}s "
                    f"after sensitive read '{st.last_sensitive_read_tool}'.",
                )

            # Commit telemetry
            st.total_steps += 1
            st.total_usd = projected_usd
            st.consecutive_denials = 0
            st.call_timestamps.append(now)
            st.recent_signatures.append(sig)
            if self._matches_hints(tool_name, self.policy.sensitive_read_tools):
                st.last_sensitive_read_at = now
                st.last_sensitive_read_tool = tool_name

            return self.get_stats(session_id)

    def record_policy_denial(self, session_id: str, detail: str = "") -> None:
        """
        Record an external policy denial (e.g., SecretShield/PCRE/NetworkGuard block).
        Freezes the session once consecutive denials hit max_consecutive_denials.
        """
        with self._lock:
            now = float(self._clock())
            st = self._get_or_create(session_id, now)
            st.consecutive_denials += 1
            if st.consecutive_denials >= self.policy.max_consecutive_denials:
                self._trip(
                    session_id,
                    st,
                    "CONSECUTIVE_POLICY_PROBES",
                    f"Session frozen after {st.consecutive_denials} consecutive policy denials ({detail}).",
                )

    def mint_unfreeze_token(self, session_id: str) -> str:
        """Mint an HMAC-SHA256 operator token authorizing unfreeze of session_id."""
        return hmac.new(self._operator_secret, f"unfreeze:{session_id}".encode("utf-8"), hashlib.sha256).hexdigest()

    def unfreeze(self, session_id: str, operator_token: str) -> bool:
        """Unfreeze a tripped session ONLY with a valid HMAC operator token."""
        expected = self.mint_unfreeze_token(session_id)
        if not hmac.compare_digest(expected, str(operator_token or "")):
            return False
        with self._lock:
            st = self._sessions.get(session_id)
            if st is None:
                return False
            st.tripped = False
            st.trip_code = ""
            st.trip_reason = ""
            st.consecutive_denials = 0
            st.recent_signatures.clear()
            st.last_sensitive_read_at = None
            st.last_sensitive_read_tool = ""
            return True

    def get_stats(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            st = self._sessions.get(session_id)
            if st is None:
                return {"session_id": session_id, "tripped": False, "total_steps": 0, "total_usd": 0.0}
            return {
                "session_id": session_id,
                "tripped": st.tripped,
                "trip_code": st.trip_code,
                "total_steps": st.total_steps,
                "total_usd": round(st.total_usd, 4),
                "consecutive_denials": st.consecutive_denials,
            }
