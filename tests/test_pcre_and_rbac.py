"""Tests for PCRE Deterministic Formal Verifier, Shadow Audit Mode, and Dashboard RBAC Hardening."""
import os
import shutil
import tempfile
import unittest

from fastapi.testclient import TestClient
from brinelock.core.pcre_verifier import PCREVerifier
from brinelock.web.app import create_app
from brinelock.vibe import VibeSession


class TestPCREVerifierAndDashboardRBAC(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.orig_db = os.environ.get("SENTINEL_AUTH_DB")
        self.db_path = os.path.join(self.temp_dir, "pcre_test.db")
        os.environ["SENTINEL_AUTH_DB"] = self.db_path
        self.session = VibeSession(workspace=self.temp_dir, subject="pcre_test_agent")
        self.app = create_app(session=self.session)
        self.client = TestClient(self.app)

    def tearDown(self):
        if self.orig_db is None:
            os.environ.pop("SENTINEL_AUTH_DB", None)
        else:
            os.environ["SENTINEL_AUTH_DB"] = self.orig_db
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_pcre_deterministic_invariants_and_cache(self):
        v = PCREVerifier(shadow_audit_mode=False)

        # Safe SQL -> UNSAT + signed proof header
        r_safe1 = v.verify("execute_sql", {"query": "SELECT id FROM users WHERE id = 1;"})
        self.assertEqual(r_safe1.verdict, "UNSAT")
        self.assertEqual(r_safe1.enforcement_action, "ALLOW")
        self.assertFalse(r_safe1.cache_hit)
        self.assertIsNotNone(r_safe1.proof_header)
        self.assertIn("verdict=UNSAT", r_safe1.proof_header)

        # Repeated shape -> AST template cache hit
        r_safe2 = v.verify("execute_sql", {"query": "SELECT email FROM users WHERE id = 2;"})
        self.assertEqual(r_safe2.verdict, "UNSAT")
        self.assertTrue(r_safe2.cache_hit)

        # Destructive DDL -> SAT + BLOCK + counterexample
        r_drop = v.verify("execute_sql", {"query": "DROP TABLE customers;"})
        self.assertEqual(r_drop.verdict, "SAT")
        self.assertEqual(r_drop.enforcement_action, "BLOCK")
        self.assertIsNone(r_drop.proof_header)
        self.assertIn("INV-SQL-01", r_drop.counterexample["reason"])

        # Unbounded DELETE -> SAT + INV-SQL-02
        r_del = v.verify("execute_sql", {"query": "DELETE FROM sessions;"})
        self.assertEqual(r_del.verdict, "SAT")
        self.assertIn("INV-SQL-02", r_del.counterexample["reason"])

        # Financial cap -> SAT > $50,000, UNSAT <= $50,000
        r_wire_bad = v.verify("treasury_wire", {"amount": 250000, "currency": "USD"})
        self.assertEqual(r_wire_bad.verdict, "SAT")
        self.assertIn("INV-FIN-01", r_wire_bad.counterexample["reason"])

        r_wire_ok = v.verify("treasury_wire", {"amount": 1200, "currency": "USD"})
        self.assertEqual(r_wire_ok.verdict, "UNSAT")

        # Wildcard IAM -> SAT + INV-IAM-01
        r_iam = v.verify("aws_iam_put_policy", {"Effect": "Allow", "Action": "*", "Resource": "*"})
        self.assertEqual(r_iam.verdict, "SAT")
        self.assertIn("INV-IAM-01", r_iam.counterexample["reason"])

    def test_pcre_shadow_audit_mode_and_endpoints(self):
        # Toggle Shadow Audit Mode ON
        res_mode = self.client.post("/api/pcre/mode", json={"shadow_audit_mode": True})
        self.assertEqual(res_mode.status_code, 200)
        self.assertEqual(res_mode.json()["mode"], "SHADOW_AUDIT")

        # Verify DROP TABLE in Shadow Audit -> SAT + SHADOW_LOG (zero-drop)
        res_shadow = self.client.post(
            "/api/pcre/verify",
            json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE orders;"}, "route_to_console": True},
        )
        self.assertEqual(res_shadow.status_code, 200)
        body = res_shadow.json()
        self.assertEqual(body["verdict"], "SAT")
        self.assertEqual(body["enforcement_action"], "SHADOW_LOG")
        self.assertIsNone(body["queued_request_id"])

        # Promote back to ENFORCE -> routes SAT simulation to pending approvals
        self.client.post("/api/pcre/mode", json={"shadow_audit_mode": False})
        res_enf = self.client.post(
            "/api/pcre/verify",
            json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE orders;"}, "route_to_console": True},
        )
        self.assertEqual(res_enf.status_code, 200)
        self.assertEqual(res_enf.json()["enforcement_action"], "BLOCK")
        self.assertIsNotNone(res_enf.json()["queued_request_id"])

        # Safe SQL returns X-BrineLock-Proof HTTP header
        res_ok = self.client.post(
            "/api/pcre/verify",
            json={"tool_name": "execute_sql", "arguments": {"query": "SELECT 1 FROM orders WHERE id=1;"}},
        )
        self.assertEqual(res_ok.status_code, 200)
        self.assertIn("x-brinelock-proof", {k.lower(): v for k, v in res_ok.headers.items()})

    def test_dashboard_rbac_and_onboarding_hardening(self):
        html = self.client.get("/dashboard").text
        # Zero hardcoded fake admin data
        self.assertNotIn("security@acmecorp.io", html)
        self.assertNotIn(">1,428<", html)
        # Tab switch strictly preserves hidden on admin button for non-admins
        self.assertIn("#console-tablist [role=\"tab\"]", html)
        self.assertIn("const hiddenClass = (isGodBtn && !isAdmin) ? 'hidden ' : '';", html)
        # Quickstart onboarding and PCRE verifier tab present
        self.assertIn('id="quickstart-onboarding-banner"', html)
        self.assertIn('id="tab-pcre"', html)
        self.assertIn('id="btn-tab-pcre"', html)


if __name__ == "__main__":
    unittest.main()
