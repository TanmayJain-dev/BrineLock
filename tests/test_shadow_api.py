"""
Unit Tests for API Shadow Sandbox (Header sanitization & Dry-Run Preview)
"""

import unittest
from agent_sentinel.shadow.api_shadow import ApiShadow


class TestApiShadow(unittest.TestCase):

    def setUp(self):
        self.api_shadow = ApiShadow()

    def test_preview_request_redacts_credentials(self):
        diff = self.api_shadow.preview_request(
            endpoint="https://api.crm.com/v1/customers",
            method="POST",
            headers={
                "Authorization": "Bearer super_secret_jwt_token_12345",
                "X-Api-Key": "live_prod_key_998877",
                "Content-Type": "application/json",
            },
            payload={
                "customer_id": 402,
                "api_key": "customer_third_party_secret",
                "notes": "Legitimate customer memo",
            },
        )

        self.assertEqual(diff.method, "POST")
        self.assertEqual(diff.endpoint, "https://api.crm.com/v1/customers")

        # Verify sensitive headers were redacted
        self.assertIn("REDACTED", diff.headers["Authorization"])
        self.assertIn("REDACTED", diff.headers["X-Api-Key"])
        self.assertEqual(diff.headers["Content-Type"], "application/json")

        # Verify sensitive payload fields were redacted
        self.assertIn("REDACTED", diff.payload["api_key"])
        self.assertEqual(diff.payload["notes"], "Legitimate customer memo")


if __name__ == "__main__":
    unittest.main()
