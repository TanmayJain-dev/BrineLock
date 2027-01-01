"""Tests for BrineLock PinnedEgressExecutor (DNS rebinding, IPv4-mapped IPv6, redirects, size caps)."""
from __future__ import annotations

import unittest

from brinelock.core.secret_shield import SecretShield
from brinelock.shadow.egress_executor import (
    DnsRebindingBlockedError,
    PinnedEgressExecutor,
    RedirectBlockedError,
    ResponseTooLargeError,
    is_ip_blocked,
)
from brinelock.shadow.network_guard import EgressDomainBlockedError, NetworkGuard


class TestPinnedEgressExecutor(unittest.TestCase):
    def test_01_ip_classifier_blocks_private_loopback_cgnat_imds_and_mapped_v6(self):
        blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "0.0.0.0",
        ]
        for ip in blocked:
            with self.subTest(ip=ip):
                self.assertTrue(is_ip_blocked(ip), f"Expected {ip} to be blocked")

    def test_02_ip_classifier_allows_public_ips(self):
        for ip in ("93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"):
            with self.subTest(ip=ip):
                self.assertFalse(is_ip_blocked(ip))

    def test_03_blocks_dns_rebinding_resolving_to_aws_imds(self):
        guard = NetworkGuard(allowed_domains=["rebind.example.com"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            resolver=lambda host, port: ["169.254.169.254"],
        )
        with self.assertRaises(DnsRebindingBlockedError):
            ex.resolve_and_validate("https://rebind.example.com/latest/meta-data/")

    def test_04_blocks_dual_record_poisoning_with_one_public_and_one_private_ip(self):
        guard = NetworkGuard(allowed_domains=["dual.example.com"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            resolver=lambda host, port: ["93.184.216.34", "10.0.0.5"],
        )
        with self.assertRaises(DnsRebindingBlockedError):
            ex.resolve_and_validate("https://dual.example.com/api")

    def test_05_blocks_subdomain_localhost_cve_2026_141591(self):
        guard = NetworkGuard(allowed_domains=["*"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            resolver=lambda host, port: ["93.184.216.34"],
        )
        with self.assertRaises(EgressDomainBlockedError):
            ex.resolve_and_validate("http://evil.localhost/admin")

    def test_06_blocks_ipv4_mapped_ipv6_resolution(self):
        guard = NetworkGuard(allowed_domains=["v6.example.com"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            resolver=lambda host, port: ["::ffff:127.0.0.1"],
        )
        with self.assertRaises(DnsRebindingBlockedError):
            ex.resolve_and_validate("https://v6.example.com/")

    def test_07_single_dns_lookup_pins_ip_to_transport(self):
        calls = []

        def fake_resolver(host, port):
            calls.append((host, port))
            return ["93.184.216.34"]

        captured = {}

        def fake_transport(**kwargs):
            captured.update(kwargs)
            return 200, {"content-type": "application/json"}, b'{"ok":true}'

        guard = NetworkGuard(allowed_domains=["api.stripe.com"])
        ex = PinnedEgressExecutor(network_guard=guard, resolver=fake_resolver, transport=fake_transport)
        resp = ex.request("POST", "https://api.stripe.com/v1/charges", body='{"amount":10}')

        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.pinned_ip, "93.184.216.34")
        self.assertEqual(len(calls), 1, "DNS MUST be resolved exactly once to prevent TOCTOU rebinding")
        self.assertEqual(captured["pinned_ip"], "93.184.216.34")
        self.assertEqual(captured["hostname"], "api.stripe.com")

    def test_08_blocks_redirect_hop_to_aws_metadata_ip(self):
        def fake_transport(**kwargs):
            return 302, {"location": "http://169.254.169.254/latest/meta-data/"}, b""

        guard = NetworkGuard(allowed_domains=["*"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            resolver=lambda h, p: ["93.184.216.34"],
            transport=fake_transport,
        )
        with self.assertRaises(EgressDomainBlockedError):
            ex.request("GET", "https://example.com/start")

    def test_09_strips_authorization_header_on_cross_host_redirect(self):
        seen_headers = []

        def fake_transport(**kwargs):
            seen_headers.append((kwargs["hostname"], dict(kwargs["headers"])))
            if kwargs["hostname"] == "a.example.com":
                return 302, {"location": "https://b.example.com/final"}, b""
            return 200, {}, b"done"

        guard = NetworkGuard(allowed_domains=["a.example.com", "b.example.com"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            resolver=lambda h, p: ["93.184.216.34"],
            transport=fake_transport,
        )
        resp = ex.request(
            "GET",
            "https://a.example.com/start",
            headers={"Authorization": "Bearer top-secret", "X-Trace": "123"},
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.redirect_hops, 1)
        self.assertIn("Authorization", seen_headers[0][1])
        self.assertNotIn("Authorization", seen_headers[1][1])
        self.assertEqual(seen_headers[1][1]["X-Trace"], "123")

    def test_10_blocks_excessive_redirect_chain(self):
        def fake_transport(**kwargs):
            return 302, {"location": "https://api.example.com/loop"}, b""

        guard = NetworkGuard(allowed_domains=["api.example.com"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            resolver=lambda h, p: ["93.184.216.34"],
            transport=fake_transport,
            max_redirects=2,
        )
        with self.assertRaises(RedirectBlockedError):
            ex.request("GET", "https://api.example.com/loop")

    def test_11_enforces_max_response_bytes_cap(self):
        guard = NetworkGuard(allowed_domains=["api.example.com"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            resolver=lambda h, p: ["93.184.216.34"],
            transport=lambda **kw: (200, {}, b"X" * 2048),
            max_response_bytes=1024,
        )
        with self.assertRaises(ResponseTooLargeError):
            ex.request("GET", "https://api.example.com/big")

    def test_12_injects_secret_shield_header_only_for_verified_host(self):
        shield = SecretShield()
        handle = shield.register_secret(
            "STRIPE_KEY",
            "sk_live_REAL_12345",
            allowed_hosts=["api.stripe.com"],
            allowed_slots=["headers.authorization"],
        )
        captured = {}

        def fake_transport(**kwargs):
            captured.update(kwargs)
            return 200, {}, b"ok"

        guard = NetworkGuard(allowed_domains=["api.stripe.com"])
        ex = PinnedEgressExecutor(
            network_guard=guard,
            secret_shield=shield,
            resolver=lambda h, p: ["93.184.216.34"],
            transport=fake_transport,
        )
        ex.request("GET", "https://api.stripe.com/v1/balance", headers={"Authorization": f"Bearer {handle}"})
        self.assertEqual(captured["headers"]["Authorization"], "Bearer sk_live_REAL_12345")


if __name__ == "__main__":
    unittest.main()
