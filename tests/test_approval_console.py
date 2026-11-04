"""
Unit Tests for Interactive HITL Approval Console
"""

import unittest
from agent_sentinel.core.capabilities import CapabilityAuthority
from agent_sentinel.ui.approval_console import ApprovalConsoleManager


class TestApprovalConsole(unittest.TestCase):

    def setUp(self):
        self.authority = CapabilityAuthority()
        self.console_mgr = ApprovalConsoleManager(authority=self.authority)

    def test_queue_and_approve_request(self):
        req = self.console_mgr.queue_request(
            tool_name="wire_transfer",
            arguments={"amount": 25000, "dest": "acct_88"},
            state_diff={"summary": "Large external wire"},
            agent_id="finance_bot_1",
        )

        self.assertEqual(req.status, "PENDING")
        self.assertEqual(len(self.console_mgr.list_pending()), 1)

        # Operator approves
        token = self.console_mgr.approve_request(req.request_id, operator_id="security_lead")
        self.assertIsNotNone(token)
        self.assertEqual(req.status, "APPROVED")
        self.assertEqual(len(self.console_mgr.list_pending()), 0)

        # Verify the generated approval token is cryptographically valid
        valid = self.authority.verify_hitl_approval(
            approval_token=token,
            tool_name="wire_transfer",
            arguments={"amount": 25000, "dest": "acct_88"},
        )
        self.assertTrue(valid)

    def test_reject_request(self):
        req = self.console_mgr.queue_request(
            tool_name="delete_prod_cluster",
            arguments={},
            state_diff={"summary": "Cluster wipe"},
            agent_id="rogue_bot",
        )

        self.console_mgr.reject_request(req.request_id, reason="Unauthorized command pattern")
        self.assertEqual(req.status, "REJECTED")
        self.assertEqual(req.rejection_reason, "Unauthorized command pattern")


if __name__ == "__main__":
    unittest.main()
