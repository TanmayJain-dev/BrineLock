"""
Unit Tests for Ed25519 Asymmetric Capability Tokens & Third-Party Discharges
"""

import unittest
from agent_sentinel.core.asymmetric_tokens import (
    AsymmetricCapabilityAuthority,
    AsymmetricCapabilityToken,
)
from agent_sentinel.core.exceptions import (
    UnauthorizedToolError,
    CapabilityCaveatViolationError,
    InvalidCapabilityTokenError,
    ExpiredCapabilityTokenError,
    CapabilitySecurityError,
)


class TestAsymmetricTokens(unittest.TestCase):

    def setUp(self):
        self.authority = AsymmetricCapabilityAuthority()
        self.token = self.authority.mint_root_token(
            subject="asym_worker_1",
            allowed_tools=["read_file", "write_file"],
            caveats=["*:path_prefix:path:/safe/dir"],
            ttl_seconds=3600,
        )

    def test_valid_ed25519_verification(self):
        # Verification using public key only
        valid = self.authority.verify_token(
            token=self.token,
            tool_name="read_file",
            arguments={"path": "/safe/dir/file.txt"},
            authority_public_key_b64=self.authority.public_key_b64,
        )
        self.assertTrue(valid)

    def test_unauthorized_tool_rejected(self):
        with self.assertRaises(UnauthorizedToolError):
            self.authority.verify_token(self.token, "execute_bash", {})

    def test_path_prefix_caveat_enforced(self):
        with self.assertRaises(CapabilityCaveatViolationError):
            self.authority.verify_token(
                self.token, "read_file", {"path": "/etc/shadow"}
            )

    def test_third_party_discharge_macaroon(self):
        # Mint token requiring a third-party discharge
        token_with_discharge = self.authority.mint_root_token(
            subject="finance_agent",
            allowed_tools=["wire_transfer"],
            caveats=["discharge_required:https://auth.company.org"],
        )

        # Verification fails without discharge
        with self.assertRaises(CapabilityCaveatViolationError) as ctx:
            self.authority.verify_token(token_with_discharge, "wire_transfer", {})
        self.assertIn("Third-party authorization discharge", str(ctx.exception))

        # Attach valid discharge
        token_with_discharge.attach_discharge({
            "issuer": "https://auth.company.org",
            "approver": "cfo@company.org",
            "expired": False,
        })

        valid = self.authority.verify_token(token_with_discharge, "wire_transfer", {})
        self.assertTrue(valid)

    def test_ed25519_tampered_signature_detected(self):
        tampered_token = AsymmetricCapabilityToken.from_dict(self.token.to_dict())
        tampered_token.allowed_tools.append("admin_shell")

        with self.assertRaises(InvalidCapabilityTokenError):
            self.authority.verify_token(tampered_token, "admin_shell", {})


if __name__ == "__main__":
    unittest.main()
