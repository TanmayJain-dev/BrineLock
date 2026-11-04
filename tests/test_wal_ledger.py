"""
Unit Tests for Write-Ahead Log (WAL) & Saga State Transitions
"""

import unittest
import tempfile
import os
from agent_sentinel.ledger.wal_ledger import WalActionLedger, SagaStatus
from agent_sentinel.core.taxonomy import ActionClass
from agent_sentinel.core.exceptions import IrreversibleActionError


class TestWalActionLedger(unittest.TestCase):

    def setUp(self):
        self.temp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False).name
        self.ledger = WalActionLedger(db_path=self.temp_db)

    def tearDown(self):
        if os.path.exists(self.temp_db):
            os.remove(self.temp_db)

    def test_propose_and_commit_flow(self):
        entry_id = self.ledger.propose_action(
            token_id="tok_wal",
            agent_id="worker_alpha",
            tool_name="update_status",
            arguments={"id": 42, "status": "active"},
            action_class=ActionClass.CLASS_A_REVERSIBLE,
            state_diff={"diff": "status changed"},
        )
        self.assertGreater(entry_id, 0)

        committed = self.ledger.commit_action(entry_id)
        self.assertEqual(committed.status, SagaStatus.COMMITTED)
        self.assertNotEqual(committed.merkle_leaf_hash, "")

        # Verify inclusion proof from the SMT
        proof = self.ledger.get_inclusion_proof(entry_id)
        self.assertTrue(proof.verify())

    def test_saga_compensation_lifecycle(self):
        # Register a compensator
        rolled_back = []

        def cancel_booking(args: dict) -> bool:
            rolled_back.append(args.get("booking_id"))
            return True

        self.ledger.register_compensator("CANCEL_BOOKING", cancel_booking)

        entry_id = self.ledger.propose_action(
            token_id="tok_saga",
            agent_id="booking_agent",
            tool_name="book_hotel",
            arguments={"booking_id": "HTL-9988"},
            action_class=ActionClass.CLASS_B_COMPENSATABLE,
            state_diff={"status": "confirmed"},
            compensation_handler="CANCEL_BOOKING",
            compensation_args={"booking_id": "HTL-9988"},
        )
        self.ledger.commit_action(entry_id)

        # Trigger Saga compensation
        success = self.ledger.compensate_action(entry_id)
        self.assertTrue(success)
        self.assertIn("HTL-9988", rolled_back)

    def test_class_c_irreversible_blocks_compensation(self):
        entry_id = self.ledger.propose_action(
            token_id="tok_c",
            agent_id="fin_agent",
            tool_name="wire_funds",
            arguments={"amount": 500},
            action_class=ActionClass.CLASS_C_IRREVERSIBLE,
            state_diff={"tx": "dispatched"},
        )
        self.ledger.commit_action(entry_id)

        with self.assertRaises(IrreversibleActionError):
            self.ledger.compensate_action(entry_id)


if __name__ == "__main__":
    unittest.main()
