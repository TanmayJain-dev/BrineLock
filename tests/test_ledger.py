"""
Unit Tests for Action Ledger & Saga Compensations
"""

import unittest
import tempfile
import os
import shutil
import sqlite3
from agent_sentinel.ledger.action_ledger import ActionLedger
from agent_sentinel.core.taxonomy import ActionClass
from agent_sentinel.core.exceptions import IrreversibleActionError


class TestActionLedger(unittest.TestCase):

    def setUp(self):
        self.ledger = ActionLedger()
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_ledger_append_and_hash_chain_integrity(self):
        self.ledger.record_action(
            token_id="tok_1",
            agent_id="agent_alpha",
            tool_name="write_file",
            arguments={"path": "test.txt", "content": "v1"},
            action_class=ActionClass.CLASS_A_REVERSIBLE,
            state_diff={"diff": "add v1"},
        )

        self.ledger.record_action(
            token_id="tok_1",
            agent_id="agent_alpha",
            tool_name="update_db",
            arguments={"id": 1, "status": "done"},
            action_class=ActionClass.CLASS_A_REVERSIBLE,
            state_diff={"diff": "status updated"},
        )

        entries = self.ledger.get_entries()
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].prev_hash, ActionLedger.GENESIS_HASH)
        self.assertEqual(entries[1].prev_hash, entries[0].entry_hash)
        self.assertTrue(self.ledger.verify_integrity())

    def test_class_a_fs_rollback(self):
        target_path = os.path.join(self.temp_dir, "notes.txt")
        with open(target_path, "w") as f:
            f.write("original version\n")

        # Simulate a mutation that overwrote the file
        with open(target_path, "w") as f:
            f.write("mutated version\n")

        # Record in ledger with inverse action
        entry = self.ledger.record_action(
            token_id="tok_fs",
            agent_id="agent_writer",
            tool_name="write_file",
            arguments={"path": target_path, "content": "mutated version\n"},
            action_class=ActionClass.CLASS_A_REVERSIBLE,
            state_diff={"diff": "modified"},
            compensation_handler="BUILTIN_FS_COMPENSATOR",
            compensation_args={
                "type": "WRITE_FILE",
                "path": target_path,
                "content": "original version\n",
            },
        )

        # Execute rollback
        success = self.ledger.rollback_entry(entry.entry_id)
        self.assertTrue(success)

        with open(target_path, "r") as f:
            restored_content = f.read()
        self.assertEqual(restored_content, "original version\n")

    def test_class_b_saga_compensation(self):
        # Setup mock external reservation state
        calendar_bookings = {"slot_10am": "reserved_for_user"}

        def cancel_slot_compensator(args: dict) -> bool:
            slot = args.get("slot")
            if slot in calendar_bookings:
                del calendar_bookings[slot]
                return True
            return False

        self.ledger.register_compensator("CANCEL_CALENDAR_SLOT", cancel_slot_compensator)

        entry = self.ledger.record_action(
            token_id="tok_saga",
            agent_id="agent_scheduler",
            tool_name="book_slot",
            arguments={"slot": "slot_10am"},
            action_class=ActionClass.CLASS_B_COMPENSATABLE,
            state_diff={"slot": "slot_10am", "status": "booked"},
            compensation_handler="CANCEL_CALENDAR_SLOT",
            compensation_args={"slot": "slot_10am"},
        )

        self.assertIn("slot_10am", calendar_bookings)

        # Trigger rollback
        success = self.ledger.rollback_entry(entry.entry_id)
        self.assertTrue(success)
        self.assertNotIn("slot_10am", calendar_bookings)

    def test_class_c_irreversible_blocks_rollback(self):
        entry = self.ledger.record_action(
            token_id="tok_crit",
            agent_id="agent_sender",
            tool_name="send_external_email",
            arguments={"recipient": "boss@corp.com", "body": "Live announcement"},
            action_class=ActionClass.CLASS_C_IRREVERSIBLE,
            state_diff={"email_sent": True},
        )

        with self.assertRaises(IrreversibleActionError) as ctx:
            self.ledger.rollback_entry(entry.entry_id)
        self.assertIn("Class C (Strictly Irreversible)", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
