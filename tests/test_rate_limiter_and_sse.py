"""Tests for PersistentRateLimiter (cross-worker durability + concurrency) and EventStreamBroker (SSE isolation)."""
from __future__ import annotations

import asyncio
import concurrent.futures
import importlib.util as _ilu
import tempfile
import unittest
from pathlib import Path

_WEB_DIR = Path(__file__).resolve().parents[1] / "brinelock" / "web"


def _load_isolated(mod_name: str, rel_file: str):
    spec = _ilu.spec_from_file_location(mod_name, str(_WEB_DIR / rel_file))
    mod = _ilu.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_rl_mod = _load_isolated("brinelock_rate_limiter_iso", "rate_limiter.py")
_sse_mod = _load_isolated("brinelock_sse_stream_iso", "sse_stream.py")
PersistentRateLimiter = _rl_mod.PersistentRateLimiter
EventStreamBroker = _sse_mod.EventStreamBroker


class _FakeClock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


class TestPersistentRateLimiter(unittest.TestCase):
    def test_01_persists_limits_across_separate_worker_instances(self):
        clk = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "rl.db")
            worker_a = PersistentRateLimiter(db_path=db, clock=clk)
            worker_b = PersistentRateLimiter(db_path=db, clock=clk)

            self.assertEqual(worker_a.allow("ip:1.2.3.4", limit=2, window_seconds=60), (True, 0))
            self.assertEqual(worker_b.allow("ip:1.2.3.4", limit=2, window_seconds=60), (True, 0))
            allowed, retry = worker_a.allow("ip:1.2.3.4", limit=2, window_seconds=60)
            self.assertFalse(allowed)
            self.assertGreaterEqual(retry, 1)

            # After sliding window elapses, requests are permitted again
            clk.advance(61.0)
            self.assertEqual(worker_b.allow("ip:1.2.3.4", limit=2, window_seconds=60), (True, 0))

    def test_02_concurrent_threads_never_exceed_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "rl_race.db")
            rl = PersistentRateLimiter(db_path=db)

            def hit(_):
                return rl.allow("otp:user42", limit=5, window_seconds=60)[0]

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(hit, range(12)))
            self.assertEqual(sum(1 for r in results if r), 5)


class TestEventStreamBroker(unittest.TestCase):
    def test_03_strict_per_tenant_isolation_and_sse_formatting(self):
        async def _run():
            broker = EventStreamBroker(max_queue_size=4)
            q1 = broker.subscribe(101)
            q2 = broker.subscribe(202)

            n = broker.publish(101, "pcre_verdict", {"tool": "execute_sql", "verdict": "SAT"})
            self.assertEqual(n, 1)
            self.assertFalse(q1.empty())
            self.assertTrue(q2.empty(), "Tenant 202 MUST NOT receive Tenant 101 events!")

            item = await q1.get()
            wire = broker.format_sse(item["event"], item["data"])
            self.assertIn("event: pcre_verdict\n", wire)
            self.assertIn('"verdict":"SAT"', wire)

            broker.unsubscribe(101, q1)
            broker.unsubscribe(202, q2)
            self.assertEqual(broker.subscriber_count(101), 0)

        asyncio.run(_run())

    def test_04_bounded_queue_drops_oldest_on_backpressure(self):
        broker = EventStreamBroker(max_queue_size=2)
        q = broker.subscribe(7)
        broker.publish(7, "ev", {"n": 1})
        broker.publish(7, "ev", {"n": 2})
        broker.publish(7, "ev", {"n": 3})
        self.assertEqual(q.qsize(), 2)
        first = q.get_nowait()["data"]["n"]
        second = q.get_nowait()["data"]["n"]
        self.assertEqual((first, second), (2, 3))


if __name__ == "__main__":
    unittest.main()
