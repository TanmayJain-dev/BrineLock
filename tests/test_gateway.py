"""
Unit Tests for SentinelGateway Orchestration & Policy Gates
"""

import unittest
import tempfile
import os
import shutil
from agent_sentinel.gateway.gateway import SentinelGateway
from agent_sentinel.core.capabilities import CapabilityAuthority, Caveat
from agent_sentinel.core.taxonomy import ActionClass
from agent_sentinel.core.exceptions import (
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    HumanApprovalRequiredException,
)
from agent_sentinel.shadow.fs_shadow import FilesystemShadow
from agent_sentinel.shadow.runner import ShadowRunner


class TestSentinelGateway(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.authority = CapabilityAuthority()
        self.fs_shadow = FilesystemShadow(workspace_root=self.temp_dir)
        self.shadow_runner = ShadowRunner(fs_shadow=self.fs_shadow)
        self.gateway = SentinelGateway(
            authority=self.authority,
            shadow_runner=self.shadow_runner,
        )

        # Register Class A tool: write_workspace_file
        def do_write_file(path: str, content: str):
            full_path = os.path.join(self.temp_dir, path) if not os.path.isabs(path) else path
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            with open(full_path, "w", encoding="utf-8") as f:
                f.write(content)
            return f"Wrote {len(content)} bytes to {path}"

        self.gateway.register_tool(
            name="write_workspace_file",
            executor=do_write_file,
            action_class=ActionClass.CLASS_A_REVERSIBLE,
            shadow_type="filesystem",
        )

        # Register Class C tool: send_live_email
        def do_send_email(recipient: str, subject: str, body: str):
            return f"Dispatched email to {recipient}"

        self.gateway.register_tool(
            name="send_live_email",
            executor=do_send_email,
            action_class=ActionClass.CLASS_C_IRREVERSIBLE,
            shadow_type="api",
        )

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_class_a_execution_and_diff(self):
        token = self.authority.mint_root_token(
            subject="worker_agent",
            allowed_tools=["write_workspace_file"],
            caveats=[Caveat.path_prefix("path", self.temp_dir)],
        )

        target = os.path.join(self.temp_dir, "report.txt")
        res = self.gateway.execute(
            token=token,
            tool_name="write_workspace_file",
            arguments={"path": target, "content": "Quarterly summary data\n"},
        )

        self.assertTrue(res.success)
        self.assertIn("Wrote 23 bytes", res.output)
        self.assertEqual(res.state_diff.action_class, ActionClass.CLASS_A_REVERSIBLE)
        self.assertEqual(res.state_diff.fs_diff.operation, "CREATE")
        self.assertIsNotNone(res.ledger_entry)

        # Verify file exists
        with open(target, "r") as f:
            self.assertEqual(f.read(), "Quarterly summary data\n")

        # Rollback via ledger
        self.gateway.ledger.rollback_entry(res.ledger_entry.entry_id)
        self.assertFalse(os.path.exists(target))

    def test_class_c_requires_hitl_clearance(self):
        token = self.authority.mint_root_token(
            subject="email_agent",
            allowed_tools=["send_live_email"],
        )

        args = {"recipient": "client@enterprise.com", "subject": "Contract", "body": "Attached"}

        # Attempt without HITL approval token -> MUST RAISE HumanApprovalRequiredException
        with self.assertRaises(HumanApprovalRequiredException) as ctx:
            self.gateway.execute(
                token=token,
                tool_name="send_live_email",
                arguments=args,
            )
        self.assertIn("CLASS_C_IRREVERSIBLE", str(ctx.exception))

        # Mint cryptographic human clearance token
        approval_token = self.authority.mint_hitl_approval(
            tool_name="send_live_email",
            arguments=args,
            operator_id="security_officer_bob",
        )

        # Execution with valid HITL token succeeds
        res = self.gateway.execute(
            token=token,
            tool_name="send_live_email",
            arguments=args,
            hitl_approval_token=approval_token,
        )

        self.assertTrue(res.success)
        self.assertIn("Dispatched email", res.output)
        self.assertEqual(res.ledger_entry.status, "IRREVERSIBLE")


if __name__ == "__main__":
    unittest.main()
