"""
Unit Tests for Capability Tokens and Attenuation (Macaroon O-Caps)
"""

import unittest
import time
from brinelock.core.capabilities import (
    Caveat,
    CapabilityToken,
    CapabilityAuthority,
)
from brinelock.core.exceptions import (
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    ExpiredCapabilityTokenError,
    InvalidCapabilityTokenError,
    CapabilitySecurityError,
)


class TestCapabilities(unittest.TestCase):

    def setUp(self):
        self.authority = CapabilityAuthority()
        self.allowed_tools = ["read_file", "write_file", "search_db"]
        self.caveats = [
            Caveat.path_prefix("path", "/tmp/agent_workspace"),
            Caveat.max_invocations(3),
        ]
        self.root_token = self.authority.mint_root_token(
            subject="primary_agent_1",
            allowed_tools=self.allowed_tools,
            ttl_seconds=60.0,
            caveats=self.caveats,
        )

    def test_root_token_valid_execution(self):
        valid = self.authority.verify_token(
            token=self.root_token,
            tool_name="read_file",
            arguments={"path": "/tmp/agent_workspace/notes.txt"},
            invocation_count=1,
        )
        self.assertTrue(valid)

    def test_path_prefix_rejects_sibling_folder_spoofing(self):
        # /tmp/agent_workspace_secrets must not match /tmp/agent_workspace
        with self.assertRaises(CapabilityCaveatViolationError):
            self.authority.verify_token(
                token=self.root_token,
                tool_name="read_file",
                arguments={"path": "/tmp/agent_workspace_secrets/keys.txt"},
                invocation_count=1,
            )

    def test_unauthorized_tool_blocked(self):
        with self.assertRaises(UnauthorizedToolError) as ctx:
            self.authority.verify_token(
                token=self.root_token,
                tool_name="drop_database",
                arguments={},
            )
        self.assertIn("drop_database", str(ctx.exception))

    def test_path_prefix_caveat_violation_blocked(self):
        with self.assertRaises(CapabilityCaveatViolationError) as ctx:
            self.authority.verify_token(
                token=self.root_token,
                tool_name="read_file",
                arguments={"path": "/etc/passwd"},
            )
        self.assertIn("outside permitted prefix", str(ctx.exception))

    def test_path_traversal_attack_blocked(self):
        with self.assertRaises(CapabilityCaveatViolationError):
            self.authority.verify_token(
                token=self.root_token,
                tool_name="read_file",
                arguments={"path": "/tmp/agent_workspace/../../etc/shadow"},
            )

    def test_max_invocations_exceeded(self):
        with self.assertRaises(CapabilityCaveatViolationError) as ctx:
            self.authority.verify_token(
                token=self.root_token,
                tool_name="read_file",
                arguments={"path": "/tmp/agent_workspace/data.json"},
                invocation_count=4,
            )
        self.assertIn("Invocation limit exceeded", str(ctx.exception))

    def test_token_expiration(self):
        expired_token = self.authority.mint_root_token(
            subject="short_lived_agent",
            allowed_tools=["read_file"],
            ttl_seconds=-10.0,  # Already expired
        )
        with self.assertRaises(ExpiredCapabilityTokenError):
            self.authority.verify_token(
                token=expired_token,
                tool_name="read_file",
                arguments={},
            )

    def test_signature_tamper_detection(self):
        corrupted_token = CapabilityToken.from_dict(self.root_token.to_dict())
        corrupted_token.allowed_tools.append("admin_execute")
        with self.assertRaises(InvalidCapabilityTokenError):
            self.authority.verify_token(
                token=corrupted_token,
                tool_name="admin_execute",
                arguments={},
            )

    def test_subagent_attenuation(self):
        # Delegate to subagent: can only read_file, adds stricter caveat
        subagent_token = self.root_token.attenuate(
            new_allowed_tools=["read_file"],
            new_caveats=[Caveat.param_eq("read_mode", "readonly")],
        )

        self.assertEqual(subagent_token.allowed_tools, ["read_file"])
        self.assertEqual(subagent_token.delegation_depth, 1)

        # write_file is now forbidden for subagent
        with self.assertRaises(UnauthorizedToolError):
            self.authority.verify_token(
                token=subagent_token,
                tool_name="write_file",
                arguments={"path": "/tmp/agent_workspace/test.txt"},
            )

        # read_file with read_mode='readonly' is allowed
        valid = self.authority.verify_token(
            token=subagent_token,
            tool_name="read_file",
            arguments={"path": "/tmp/agent_workspace/notes.txt", "read_mode": "readonly"},
        )
        self.assertTrue(valid)

        # read_file with read_mode='readwrite' is blocked by new caveat
        with self.assertRaises(CapabilityCaveatViolationError):
            self.authority.verify_token(
                token=subagent_token,
                tool_name="read_file",
                arguments={"path": "/tmp/agent_workspace/notes.txt", "read_mode": "readwrite"},
            )

    def test_attenuation_cannot_escalate_privileges(self):
        # Subagent tries to grant itself an unauthorized tool
        with self.assertRaises(CapabilitySecurityError) as ctx:
            self.root_token.attenuate(new_allowed_tools=["super_admin_tool"])
        self.assertIn("Privilege escalation denied", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
