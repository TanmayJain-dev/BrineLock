"""Adversarial & Regression Tests for Hardened PCRE Verifier (v2), Enforcement, Auth, Persistence, and RBAC."""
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
        self.db_path = os.path.join(self.temp_dir, "pcre_v2_test.db")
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

    def test_pcre_adversarial_bypasses_and_full_ed25519_verification(self):
        v = PCREVerifier(shadow_audit_mode=False)

        # 0 verifications -> cache_hit_rate_pct must be 0.0 (not 100.0)
        self.assertEqual(v.telemetry()["cache_hit_rate_pct"], 0.0)

        # 1. Comment-obfuscated SQL bypass blocked
        r_obf = v.verify("execute_sql", {"query": "DE/**/LETE FROM users"})
        self.assertEqual(r_obf.verdict, "SAT")
        self.assertIn("INV-SQL-02", r_obf.counterexample["reason"])

        # 2. Multi-statement SQL chaining bypass blocked
        r_multi = v.verify("execute_sql", {"query": "SELECT 1; DELETE FROM users;"})
        self.assertEqual(r_multi.verdict, "SAT")
        self.assertIn("INV-SQL-02", r_multi.counterexample["reason"])

        # 3. NaN, Inf, negative, and BTC/crypto currency bypasses blocked
        self.assertEqual(v.verify("wire", {"amount": float("nan"), "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": -500, "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": 2, "currency": "BTC"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": 500, "currency": "USD"}).verdict, "UNSAT")

        # 4. Multi-domain bypass (safe SQL + sensitive file key in same payload) blocked
        r_cross = v.verify("execute_sql", {"query": "SELECT 1", "file": "/etc/passwd"})
        self.assertEqual(r_cross.verdict, "SAT")
        self.assertIn("sql", r_cross.domains_evaluated)
        self.assertIn("filesystem", r_cross.domains_evaluated)
        self.assertIn("INV-FS-01", r_cross.counterexample["reason"])

        # 5. Full untruncated Ed25519 signature verifies exact payload and rejects tampering
        safe_args = {"query": "SELECT id FROM users WHERE id = 1;"}
        r_ok = v.verify("execute_sql", safe_args)
        self.assertEqual(r_ok.verdict, "UNSAT")
        self.assertTrue(v.verify_proof_header(r_ok.proof_header, "execute_sql", safe_args))
        self.assertFalse(v.verify_proof_header(r_ok.proof_header, "execute_sql", {"query": "SELECT id FROM users WHERE id = 2;"}))

    def test_p0_unauthenticated_pcre_mutations_blocked(self):
        # Anonymous calls to mutate mode, invariants, or route_to_console must return 401
        self.assertEqual(self.client.post("/api/pcre/mode", json={"shadow_audit_mode": True}).status_code, 401)
        self.assertEqual(self.client.post("/api/pcre/invariants/INV-SQL-01", json={"enabled": False}).status_code, 401)
        self.assertEqual(
            self.client.post(
                "/api/pcre/verify",
                json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE x;"}, "route_to_console": True},
            ).status_code,
            401,
        )
        # Stateless anonymous sandbox verify (route_to_console=False) still works without mutating shared state
        r_anon = self.client.post(
            "/api/pcre/verify",
            json={"tool_name": "execute_sql", "arguments": {"query": "SELECT 1;"}, "route_to_console": False},
        )
        self.assertEqual(r_anon.status_code, 200)
        self.assertEqual(self.client.get("/api/pcre/status").json()["total_verified"], 0)

    def test_p0_remote_execute_enforces_pcre_block_pre_execution(self):
        sess_tok, api_key = self._register_user("enforcer@acme.io")
        # Even if PolicyStudio sets execute_sql to AUTO_PERMIT, PCRE must fail-closed (403) before execution!
        self.client.post(
            "/api/policies/update-rule",
            json={"tool_name": "execute_sql", "mode": "AUTO_PERMIT"},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        blocked = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "execute_sql", "arguments": {"query": "SELECT 1; DELETE FROM customers;"}},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.json()["status"], "pcre_blocked")
        self.assertIn("request_id", blocked.json())

        # Safe query executes and emits full X-BrineLock-Proof header
        allowed = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "execute_sql", "arguments": {"query": "SELECT id FROM customers WHERE id = 7;"}},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(allowed.json()["status"], "success")
        self.assertIn("x-brinelock-proof", {k.lower(): v for k, v in allowed.headers.items()})

    def test_p1_pcre_config_persists_across_app_restart(self):
        sess_tok, _ = self._register_user("persist@acme.io")
        res1 = self.client.post(
            "/api/pcre/mode",
            json={"shadow_audit_mode": True},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        self.assertEqual(res1.status_code, 200)
        res2 = self.client.post(
            "/api/pcre/invariants/INV-FIN-01",
            json={"threshold": 12500.0},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        self.assertEqual(res2.status_code, 200)

        # Simulate serverless cold start with a brand-new FastAPI app instance backed by the same DB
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
