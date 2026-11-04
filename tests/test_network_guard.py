"""
Unit Tests for Egress Network Guard & HTTP Proxy
"""

import unittest
from agent_sentinel.shadow.network_guard import (
    NetworkGuard,
    EgressDomainBlockedError,
    PayloadSchemaValidationError,
)


class TestNetworkGuard(unittest.TestCase):

    def setUp(self):
        self.guard = NetworkGuard(allowed_domains=["*.github.com", "api.stripe.com"])
        self.guard.register_schema(
            endpoint_pattern=r"api\.stripe\.com/v1/charges",
            schema={"required": ["amount", "currency", "customer_id"]},
        )
        self.guard.record_cassette(
            method="POST",
            url="https://api.stripe.com/v1/charges",
            response_data={"id": "ch_mock_12345", "status": "succeeded"},
        )

    def test_allowed_domain_passes(self):
        preview = self.guard.validate_and_preview(
            method="POST",
            url="https://api.stripe.com/v1/charges",
            headers={"Authorization": "Bearer live_sec_key_12345"},
            payload={"amount": 5000, "currency": "usd", "customer_id": "cus_99"},
        )
        self.assertTrue(preview.is_domain_allowed)
        self.assertEqual(preview.domain, "api.stripe.com")
        self.assertIn("REDACTED", preview.sanitized_headers["Authorization"])
        self.assertEqual(preview.mock_response["id"], "ch_mock_12345")

    def test_wildcard_subdomain_passes(self):
        preview = self.guard.validate_and_preview(
            method="GET",
            url="https://api.github.com/repos/TanmayJain-dev/agent-sentinel",
        )
        self.assertTrue(preview.is_domain_allowed)

    def test_unauthorized_egress_domain_blocked(self):
        with self.assertRaises(EgressDomainBlockedError) as ctx:
            self.guard.validate_and_preview(
                method="POST",
                url="https://evil-attacker.com/exfiltrate",
                payload={"stolen": "data"},
            )
        self.assertIn("evil-attacker.com", str(ctx.exception))

    def test_schema_validation_catches_missing_fields(self):
        with self.assertRaises(PayloadSchemaValidationError) as ctx:
            self.guard.validate_and_preview(
                method="POST",
                url="https://api.stripe.com/v1/charges",
                payload={"amount": 5000},  # missing currency and customer_id
            )
        self.assertIn("missing required parameter", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
