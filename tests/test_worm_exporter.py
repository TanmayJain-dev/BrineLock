"""
Unit Tests for WORM Compliance Exporter & Ed25519 Checkpoint Seals
"""

import unittest
import tempfile
import os
import shutil
from agent_sentinel.ledger.action_ledger import LedgerEntry
from agent_sentinel.ledger.worm_exporter import WormComplianceExporter


class TestWormComplianceExporter(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.exporter = WormComplianceExporter(export_dir=self.temp_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_seal_and_verify_checkpoint(self):
        entries = [
            LedgerEntry(
                entry_id=1,
                timestamp=100.0,
                token_id="tok_1",
                agent_id="agent_1",
                tool_name="write_file",
                arguments={"path": "a.txt"},
                action_class="CLASS_A_REVERSIBLE",
                state_diff={"diff": "create"},
                status="COMMITTED",
                compensation_handler=None,
                compensation_args=None,
                prev_hash="0" * 64,
                entry_hash="a" * 64,
            ),
            LedgerEntry(
                entry_id=2,
                timestamp=101.0,
                token_id="tok_1",
                agent_id="agent_1",
                tool_name="update_db",
                arguments={"id": 42},
                action_class="CLASS_A_REVERSIBLE",
                state_diff={"diff": "update"},
                status="COMMITTED",
                compensation_handler=None,
                compensation_args=None,
                prev_hash="a" * 64,
                entry_hash="b" * 64,
            ),
        ]

        checkpoint = self.exporter.seal_checkpoint(entries)
        self.assertEqual(checkpoint.checkpoint_id, 1)
        self.assertEqual(checkpoint.entry_count, 2)
        self.assertTrue(WormComplianceExporter.verify_checkpoint(checkpoint))

        # Verify exported JSON-L file on disk
        log_file = os.path.join(self.temp_dir, "checkpoint_000001.jsonl")
        self.assertTrue(os.path.exists(log_file))

    def test_tampered_checkpoint_fails_verification(self):
        entries = [
            LedgerEntry(
                entry_id=1,
                timestamp=100.0,
                token_id="tok_1",
                agent_id="agent_1",
                tool_name="write_file",
                arguments={},
                action_class="CLASS_A_REVERSIBLE",
                state_diff={},
                status="COMMITTED",
                compensation_handler=None,
                compensation_args=None,
                prev_hash="0" * 64,
                entry_hash="a" * 64,
            )
        ]

        checkpoint = self.exporter.seal_checkpoint(entries)

        # Alter merkle_root
        checkpoint.merkle_root = "0" * 64
        self.assertFalse(WormComplianceExporter.verify_checkpoint(checkpoint))


if __name__ == "__main__":
    unittest.main()
