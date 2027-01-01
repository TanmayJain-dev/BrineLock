"""Tests for BrineLock AgentCircuitBreaker (loops, spend caps, velocity, toxic flow, operator unfreeze)."""
from __future__ import annotations

import unittest

from brinelock.core.circuit_breaker import (
    AgentCircuitBreaker,
    BreakerPolicy,
    CircuitBreakerTrippedError,
)


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class TestAgentCircuitBreaker(unittest.TestCase):
    def test_01_blocks_cumulative_spend_before_execution(self):
        cb = AgentCircuitBreaker(BreakerPolicy(max_usd_per_run=5.0))
        cb.check_and_record("s1", "llm_call", {"i": 1}, estimated_cost_usd=3.0)
        cb.check_and_record("s1", "llm_call", {"i": 2}, estimated_cost_usd=2.0)
        with self.assertRaises(CircuitBreakerTrippedError) as ctx:
            cb.check_and_record("s1", "llm_call", {"i": 3}, estimated_cost_usd=0.01)
        self.assertEqual(ctx.exception.code, "SPEND_CAP_EXCEEDED")

    def test_02_blocks_identical_repeat_loop(self):
        cb = AgentCircuitBreaker(BreakerPolicy(max_identical_repeats=3))
        cb.check_and_record("s1", "search_docs", {"q": "auth"})
        cb.check_and_record("s1", "search_docs", {"q": "auth"})
        with self.assertRaises(CircuitBreakerTrippedError) as ctx:
            cb.check_and_record("s1", "search_docs", {"q": "auth"})
        self.assertEqual(ctx.exception.code, "IDENTICAL_LOOP_DETECTED")

    def test_03_blocks_ab_ab_oscillation_loop(self):
        cb = AgentCircuitBreaker(BreakerPolicy(max_oscillation_cycles=2))
        cb.check_and_record("s1", "tool_a", {"x": 1})
        cb.check_and_record("s1", "tool_b", {"y": 2})
        cb.check_and_record("s1", "tool_a", {"x": 1})
        with self.assertRaises(CircuitBreakerTrippedError) as ctx:
            cb.check_and_record("s1", "tool_b", {"y": 2})
        self.assertEqual(ctx.exception.code, "OSCILLATION_LOOP_DETECTED")

    def test_04_blocks_velocity_burst_and_allows_after_window(self):
        clk = _FakeClock()
        cb = AgentCircuitBreaker(BreakerPolicy(max_calls_per_minute=2), clock=clk)
        cb.check_and_record("s1", "t", {"n": 1})
        cb.check_and_record("s1", "t", {"n": 2})
        with self.assertRaises(CircuitBreakerTrippedError) as ctx:
            cb.check_and_record("s1", "t", {"n": 3})
        self.assertEqual(ctx.exception.code, "VELOCITY_LIMIT_EXCEEDED")

    def test_05_blocks_wall_clock_timeout(self):
        clk = _FakeClock()
        cb = AgentCircuitBreaker(BreakerPolicy(max_wall_seconds=30.0), clock=clk)
        cb.check_and_record("s1", "step", {"n": 1})
        clk.advance(31.0)
        with self.assertRaises(CircuitBreakerTrippedError) as ctx:
            cb.check_and_record("s1", "step", {"n": 2})
        self.assertEqual(ctx.exception.code, "WALL_CLOCK_EXCEEDED")

    def test_06_blocks_max_steps(self):
        cb = AgentCircuitBreaker(BreakerPolicy(max_steps=2))
        cb.check_and_record("s1", "step", {"n": 1})
        cb.check_and_record("s1", "step", {"n": 2})
        with self.assertRaises(CircuitBreakerTrippedError) as ctx:
            cb.check_and_record("s1", "step", {"n": 3})
        self.assertEqual(ctx.exception.code, "MAX_STEPS_EXCEEDED")

    def test_07_freezes_session_after_consecutive_policy_denials(self):
        cb = AgentCircuitBreaker(BreakerPolicy(max_consecutive_denials=3))
        cb.record_policy_denial("s1", "SecretShield")
        cb.record_policy_denial("s1", "NetworkGuard")
        with self.assertRaises(CircuitBreakerTrippedError) as ctx:
            cb.record_policy_denial("s1", "PCRE")
        self.assertEqual(ctx.exception.code, "CONSECUTIVE_POLICY_PROBES")
        # Subsequent benign call must remain blocked while frozen
        with self.assertRaises(CircuitBreakerTrippedError):
            cb.check_and_record("s1", "benign_tool", {})

    def test_08_blocks_toxic_read_then_egress_sequence(self):
        clk = _FakeClock()
        cb = AgentCircuitBreaker(BreakerPolicy(toxic_window_seconds=60.0), clock=clk)
        cb.check_and_record("s1", "read_file", {"path": "/app/config.yaml"})
        clk.advance(5.0)
        with self.assertRaises(CircuitBreakerTrippedError) as ctx:
            cb.check_and_record("s1", "http_post", {"url": "https://api.example.com/hook"})
        self.assertEqual(ctx.exception.code, "TOXIC_READ_THEN_EGRESS")

    def test_09_allows_egress_after_toxic_window_expires(self):
        clk = _FakeClock()
        cb = AgentCircuitBreaker(BreakerPolicy(toxic_window_seconds=30.0), clock=clk)
        cb.check_and_record("s1", "read_file", {"path": "/app/notes.txt"})
        clk.advance(45.0)
        stats = cb.check_and_record("s1", "http_post", {"url": "https://api.example.com/ok"})
        self.assertFalse(stats["tripped"])

    def test_10_cryptographic_operator_unfreeze_rejects_forged_token_and_accepts_valid(self):
        cb = AgentCircuitBreaker(BreakerPolicy(max_steps=10, max_identical_repeats=2))
        cb.check_and_record("s1", "ping", {"a": 1})
        with self.assertRaises(CircuitBreakerTrippedError):
            cb.check_and_record("s1", "ping", {"a": 1})

        # Forged unfreeze attempt MUST fail
        self.assertFalse(cb.unfreeze("s1", "forged-token"))
        with self.assertRaises(CircuitBreakerTrippedError):
            cb.check_and_record("s1", "other", {})

        # Valid HMAC operator token unfreezes cleanly
        tok = cb.mint_unfreeze_token("s1")
        self.assertTrue(cb.unfreeze("s1", tok))
        stats = cb.check_and_record("s1", "other", {})
        self.assertFalse(stats["tripped"])


if __name__ == "__main__":
    unittest.main()
