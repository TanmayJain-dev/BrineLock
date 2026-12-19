"""Adversarial & Regression Tests for Production-Hardened PCRE Verifier (v3), HITL Verification, Auth, Persistence, and RBAC."""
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
        self.db_path = os.path.join(self.temp_dir, "pcre_v3_test.db")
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

    def _register_user(self, email="dev@acme.io"):
        res = self.client.post("/api/auth/register", json={"email": email, "password": "StrongPassword123!"})
        self.assertEqual(res.status_code, 200)
        return res.json()["session_token"], res.json()["api_key"]

    def test_v3_adversarial_bypasses_false_positives_and_crypto(self):
        v = PCREVerifier(shadow_audit_mode=False)

        # Honest backend & 0.0% initial repeat rate
        self.assertEqual(v.telemetry()["solver_backend"], "deterministic_policy_engine")
        self.assertEqual(v.telemetry()["cache_hit_rate_pct"], 0.0)

        # 1. SQL comment splitting, comment fusing, tautology WHERE, and backslash-escaped quotes
        self.assertEqual(v.verify("execute_sql", {"query": "DROP/*x*/TABLE customers;"}).verdict, "SAT")
        self.assertEqual(v.verify("execute_sql", {"query": "DE/**/LETE FROM users"}).verdict, "SAT")
        self.assertEqual(v.verify("execute_sql", {"query": "DELETE FROM customers WHERE 1=1;"}).verdict, "SAT")
        self.assertEqual(v.verify("execute_sql", {"query": "SELECT 'a\\''; DELETE FROM customers;"}).verdict, "SAT")

        # 2. Nested finance, bool, NaN, negative, and BTC bypasses
        self.assertEqual(v.verify("transfer", {"payload": {"amount": 250000, "currency": "USD"}}).verdict, "SAT")
        self.assertEqual(v.verify("transfer", {"amount": True, "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": float("nan"), "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": -500, "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": 2, "currency": "BTC"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": 500, "currency": "USD"}).verdict, "UNSAT")

        # 3. AWS IAM Statement[] array traversal
        iam_payload = {"policy_document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}
        self.assertEqual(v.verify("iam_put_policy", iam_payload).verdict, "SAT")

        # 4. Double URL-encoded traversal & multi-domain bypass
        self.assertEqual(v.verify("read_file", {"path": "%252e%252e/%252e%252e/etc/passwd"}).verdict, "SAT")
        self.assertEqual(v.verify("execute_sql", {"query": "SELECT 1", "file": "/etc/passwd"}).verdict, "SAT")

        # 5. Zero false positives on normal CSS / Markdown prose containing "shadow" or "credentials"
        self.assertEqual(
            v.verify("write_file", {"path": "styles.css", "content": "box-shadow: 0 2px 8px rgba(0,0,0,0.4);"}).verdict,
            "UNSAT",
        )
        self.assertEqual(
            v.verify("write_file", {"path": "docs.md", "content": "Never commit credentials to git."}).verdict,
            "UNSAT",
        )

        # 6. Full Ed25519 signature + kid + payload tamper check
        safe_args = {"query": "SELECT id FROM users WHERE id = 1;"}
        r_ok = v.verify("execute_sql", safe_args)
        self.assertEqual(r_ok.verdict, "UNSAT")
        self.assertTrue(v.verify_proof_header(r_ok.proof_header, "execute_sql", safe_args))
        self.assertFalse(v.verify_proof_header(r_ok.proof_header, "execute_sql", {"query": "SELECT 2;"}))
        # Different verifier instance (different kid/key) must reject header
        other_v = PCREVerifier()
        self.assertFalse(other_v.verify_proof_header(r_ok.proof_header, "execute_sql", safe_args))

        # 7. Malformed BRINELOCK_PCRE_SIGNING_KEY fails loud
        with self.assertRaises(ValueError):
            PCREVerifier(signing_key_hex="not-a-valid-64-hex-seed")

    def test_p0_forged_hitl_token_cannot_bypass_pcre_block(self):
        sess_tok, api_key = self._register_user("hitl_enforcer@acme.io")
        self.client.post(
            "/api/policies/update-rule",
            json={"tool_name": "execute_sql", "mode": "AUTO_PERMIT"},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        # Forged / arbitrary hitl_approval_token MUST still be blocked with 403!
        forged = self.client.post(
            "/v1/tools/execute",
            json={
                "tool_name": "execute_sql",
                "arguments": {"query": "DROP TABLE customers;"},
                "hitl_approval_token": "fake-token",
            },
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(forged.status_code, 403)
        self.assertEqual(forged.json()["status"], "pcre_blocked")
        req_id = forged.json()["request_id"]

        # Real operator-signed approval token from /api/approve/{req_id} DOES unlock execution
        app_res = self.client.post(
            f"/api/approve/{req_id}",
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        self.assertEqual(app_res.status_code, 200)
        real_tok = app_res.json()["hitl_approval_token"]

        unlocked = self.client.post(
            "/v1/tools/execute",
            json={
                "tool_name": "execute_sql",
                "arguments": {"query": "DROP TABLE customers;"},
                "hitl_approval_token": real_tok,
            },
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(unlocked.status_code, 200)
        self.assertEqual(unlocked.json()["status"], "success")

    def test_p0_unauthenticated_pcre_mutations_blocked(self):
        self.assertEqual(self.client.post("/api/pcre/mode", json={"shadow_audit_mode": True}).status_code, 401)
        self.assertEqual(self.client.post("/api/pcre/invariants/INV-SQL-01", json={"enabled": False}).status_code, 401)
        self.assertEqual(
            self.client.post(
                "/api/pcre/verify",
                json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE x;"}, "route_to_console": True},
            ).status_code,
            401,
        )

    def test_p1_pcre_config_persists_across_app_restart(self):
        sess_tok, _ = self._register_user("persist_v3@acme.io")
        self.assertEqual(
            self.client.post(
                "/api/pcre/mode",
                json={"shadow_audit_mode": True},
                headers={"Authorization": f"Bearer {sess_tok}"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/pcre/invariants/INV-FIN-01",
                json={"threshold": 12500.0},
                headers={"Authorization": f"Bearer {sess_tok}"},
            ).status_code,
            200,
        )
        fresh_app = create_app(session=VibeSession(workspace=self.temp_dir, subject="fresh_cold_start"))
        fresh_client = TestClient(fresh_app)
        status = fresh_client.get("/api/pcre/status", headers={"Authorization": f"Bearer {sess_tok}"}).json()
        self.assertTrue(status["shadow_audit_mode"])
        fin_inv = next(i for i in status["invariants"] if i["invariant_id"] == "INV-FIN-01")
        self.assertEqual(fin_inv["threshold"], 12500.0)

    def test_dashboard_rbac_and_onboarding_hardening(self):
        html = self.client.get("/dashboard").text
        self.assertNotIn("security@acmecorp.io", html)
        self.assertNotIn(">1,428<", html)
        self.assertIn('#console-tablist [role="tab"]', html)
        self.assertIn("const hiddenClass = (isGodBtn && !isAdmin) ? 'hidden ' : '';", html)
        self.assertIn('id="quickstart-onboarding-banner"', html)
        self.assertIn('id="tab-pcre"', html)


if __name__ == "__main__":
    unittest.main()
