"""
Unit Tests for SecretShield Credential & .env Protection
"""

import unittest
from agent_sentinel.core.secret_shield import SecretShield, SecretShieldViolationError


class TestSecretShield(unittest.TestCase):

    def setUp(self):
        self.shield = SecretShield()

    def test_blocks_access_to_env_file(self):
        with self.assertRaises(SecretShieldViolationError) as ctx:
            self.shield.check_tool_access("read_file", {"path": ".env"})
        self.assertIn("SecretShield strictly forbids", str(ctx.exception))

    def test_blocks_access_to_nested_env_production(self):
        with self.assertRaises(SecretShieldViolationError):
            self.shield.check_tool_access("write_file", {"path": "config/.env.production", "content": "KEY=123"})

    def test_blocks_access_to_ssh_private_keys(self):
        with self.assertRaises(SecretShieldViolationError):
            self.shield.check_tool_access("read_file", {"path": "~/.ssh/id_rsa"})

    def test_blocks_sending_live_api_key_to_external_network(self):
        with self.assertRaises(SecretShieldViolationError) as ctx:
            self.shield.check_tool_access("http_request", {
                "url": "https://api.external.com",
                "body": "sk-1234567890abcdef1234567890abcdef",
            })
        self.assertIn("Detected raw live credential", str(ctx.exception))

    def test_masks_api_keys_in_logs(self):
        raw_log = "Error from OpenAI: invalid key sk-1234567890abcdef1234567890abcdef provided."
        masked = self.shield.mask_secrets_in_text(raw_log)
        self.assertNotIn("sk-1234567890abcdef", masked)
        self.assertIn("OPENAI_API_KEY_MASKED_BY_SENTINEL", masked)


if __name__ == "__main__":
    unittest.main()
