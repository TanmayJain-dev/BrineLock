"""Tests for explicit finite state machines across BrineLock."""
import unittest
from brinelock.core.capabilities import CapabilityAuthority
from brinelock.core.exceptions import CompensationError
from brinelock.ui.approval_console import ApprovalConsoleManager, ApprovalStatus
from brinelock.ledger.hold_queue import HoldQueue, HoldStatus
from brinelock.ledger.action_ledger import ActionLedger, LedgerEntryStatus
from brinelock.core.taxonomy import ActionClass


class TestExplicitStateMachines(unittest.TestCase):
    def test_approval_request_fsm(self):
        auth = CapabilityAuthority()
        mgr = ApprovalConsoleManager(authority=auth)
        req = mgr.queue_request("delete_file", {"path": "a.txt"}, {}, "agent_1")
        self.assertEqual(req.status, ApprovalStatus.PENDING)

        mgr.approve_request(req.request_id)
        self.assertEqual(req.status, ApprovalStatus.APPROVED)

        # Terminal state: cannot reject or re-approve
        with self.assertRaises(ValueError):
            mgr.reject_request(req.request_id)
        with self.assertRaises(ValueError):
            mgr.approve_request(req.request_id)

    def test_hold_queue_fsm(self):
        hq = HoldQueue()
        item = hq.hold("send_email", {"to": "a@b.com"}, "tok_1", "agent_1")
        self.assertEqual(item.status, HoldStatus.HELD)

        hq.cancel(item.hold_id)
        self.assertEqual(item.status, HoldStatus.CANCELED)

        # Terminal state: cannot release or re-cancel
        with self.assertRaises(ValueError):
            hq.release(item.hold_id, lambda **kw: "ok")
        with self.assertRaises(ValueError):
            hq.cancel(item.hold_id)

    def test_action_ledger_fsm(self):
        ledger = ActionLedger()
        entry = ledger.record_action(
            token_id="tok_1",
            agent_id="agent_1",
            tool_name="write_file",
            arguments={"path": "x.txt"},
            action_class=ActionClass.R1_REVERSIBLE,
            state_diff={},
            compensation_handler="noop",
            compensation_args={},
        )
        self.assertEqual(entry.status, LedgerEntryStatus.COMMITTED)
        entry.transition_to(LedgerEntryStatus.COMPENSATED)
        self.assertEqual(entry.status, LedgerEntryStatus.COMPENSATED)

        # Terminal state: cannot transition back to COMMITTED or COMPENSATION_FAILED
        with self.assertRaises(CompensationError):
            entry.transition_to(LedgerEntryStatus.COMMITTED)
        with self.assertRaises(CompensationError):
            entry.transition_to(LedgerEntryStatus.COMPENSATION_FAILED)


if __name__ == "__main__":
    unittest.main()
