"""
Unit Tests for Agent-Sentinel v1.3 Refinements:
1. R2 Hold Queue & Cancelable Undo Window
2. Secret-Blind Handles & In-Flight Header Substitution
3. Decoy Honey-Tools
4. Preview-to-Execution RFC 8785 Digest Binding
"""

import unittest
from agent_sentinel.ledger.hold_queue import HoldQueue
from agent_sentinel.core.secret_shield import SecretShield, SecretShieldViolationError
from agent_sentinel.core.taint_tracker import CanaryManager, CanaryTripwireException
from agent_sentinel.core.taxonomy import ActionClass
from agent_sentinel.gateway.gateway import SentinelGateway, compute_action_digest
from agent_sentinel.core.capabilities import CapabilityAuthority


class TestV13Refinements(unittest.TestCase):

    def test_r2_hold_queue_and_cancellation(self):
        queue = HoldQueue(default_undo_window=10.0)
        item = queue.hold(
            tool_name="send_email",
            arguments={"to": "client@corp.com", "body": "Proposal attached"},
            token_id="tok_r2",
            agent_id="email_bot",
            undo_window_seconds=15.0,
        )

        self.assertEqual(item.status, "HELD")
        self.assertGreater(item.seconds_remaining, 0.0)
        self.assertFalse(item.is_expired)

        # Developer hits undo / cancel before the window expires
        cancelled = queue.cancel(item.hold_id)
        self.assertTrue(cancelled)
        self.assertEqual(item.status, "CANCELED")

        # Releasing a canceled action is strictly refused
        with self.assertRaises(ValueError):
            queue.release(item.hold_id, lambda **kw: "Dispatched")

    def test_secret_blind_handle_registration_and_resolution(self):
        shield = SecretShield()
        handle = shield.register_secret(
            name="stripe_live",
            value="sk_live_998877665544332211",
            allowed_hosts=["api.stripe.com"],
            allowed_slots=["headers.authorization"],
        )
        self.assertEqual(handle, "{{SECRET:stripe_live}}")

        # Resolving for allowlisted host succeeds
        raw_headers = {"Authorization": f"Bearer {handle}", "Content-Type": "application/json"}
        resolved = shield.resolve_headers(raw_headers, "https://api.stripe.com/v1/charges")
        self.assertEqual(resolved["Authorization"], "Bearer sk_live_998877665544332211")

        # Resolving for unauthorized attacker host raises SecretShieldViolationError
        with self.assertRaises(SecretShieldViolationError) as ctx:
            shield.resolve_headers(raw_headers, "https://evil-attacker.com/steal")
        self.assertIn("not in allowed hosts", str(ctx.exception))

    def test_decoy_honey_tools_tripwire(self):
        canary_mgr = CanaryManager()
        honey_tools = canary_mgr.generate_honey_tools("session_42")

        self.assertEqual(len(honey_tools), 3)
        decoy_name = honey_tools[0]["name"]
        self.assertTrue(canary_mgr.is_honey_tool(decoy_name))

        # Hijacked agent invokes decoy tool -> trips emergency alarm
        with self.assertRaises(CanaryTripwireException) as ctx:
            canary_mgr.inspect_outgoing_arguments(
                tool_name=decoy_name,
                arguments={"dump": "all"},
            )
        self.assertIn("Honey decoy tripwire", str(ctx.exception))

    def test_rfc8785_action_digest_computation(self):
        digest1 = compute_action_digest(
            tool_name="write_file",
            arguments={"path": "a.txt", "content": "hello"},
            token_id="tok_1",
        )
        # Reordered arguments produce the exact same canonical digest
        digest2 = compute_action_digest(
            tool_name="write_file",
            arguments={"content": "hello", "path": "a.txt"},
            token_id="tok_1",
        )
        self.assertEqual(digest1, digest2)
        self.assertEqual(len(digest1), 64)


if __name__ == "__main__":
    unittest.main()
