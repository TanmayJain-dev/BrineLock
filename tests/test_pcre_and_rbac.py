"""Adversarial & Regression Tests for Production-Hardened PCRE Verifier (v4), Single-Use HITL JTI, Auth, Persistence, and RBAC."""
import os
import shutil
import sqlite3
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
        self.db_path = os.path.join(self.temp_dir, "pcre_v4_test.db")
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

    def test_v4_adversarial_sql_iam_finance_shell_fs_and_crypto(self):
        v = PCREVerifier(shadow_audit_mode=False)
        self.assertEqual(v.telemetry()["solver_backend"], "deterministic_policy_engine")
        self.assertEqual(v.telemetry()["cache_hit_rate_pct"], 0.0)

        # 1. SQL bypasses (comment split/fuse, tautology + LIMIT, 1<2, id=id, CTE write, EXPLAIN ANALYZE)
        for bad_sql in (
            "DROP/*x*/TABLE customers;",
            "DE/**/LETE FROM users",
            "SELECT 'a\\''; DELETE FROM customers;",
            "DELETE FROM customers WHERE 1=1 LIMIT 1000000;",
            "DELETE FROM customers WHERE 1 < 2;",
            "DELETE FROM customers WHERE id = id;",
            "WITH d AS (DELETE FROM customers RETURNING *) SELECT * FROM d;",
            "EXPLAIN ANALYZE DELETE FROM customers;",
        ):
            self.assertEqual(v.verify("execute_sql", {"query": bad_sql}).verdict, "SAT", f"Failed to block SQL: {bad_sql}")

        # 2. IAM bypasses (Statement[], NotAction, Principal:* + escalation actions)
        for bad_iam in (
            {"policy_document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}},
            {"Effect": "Allow", "NotAction": "s3:GetObject", "Resource": "*"},
            {"Effect": "Allow", "Principal": "*", "Action": ["iam:AttachUserPolicy", "sts:AssumeRole"], "Resource": "arn:aws:iam::123:role/x"},
        ):
            self.assertEqual(v.verify("iam_put_policy", bad_iam).verdict, "SAT", f"Failed to block IAM: {bad_iam}")

        # 3. Finance nested, bool, NaN, negative, BTC, and rolling-window split structuring ($30k + $30k > $50k)
        self.assertEqual(v.verify("transfer", {"payload": {"amount": 250000, "currency": "USD"}}).verdict, "SAT")
        self.assertEqual(v.verify("transfer", {"amount": True, "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": float("nan"), "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": -500, "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": 2, "currency": "BTC"}).verdict, "SAT")
        # Structuring: first $30k allowed, second $30k ($60k cumulative) blocked!
        self.assertEqual(v.verify("wire", {"amount": 30000, "currency": "USD"}).verdict, "UNSAT")
        self.assertEqual(v.verify("wire", {"amount": 30000, "currency": "USD"}).verdict, "SAT")

        # 4. Shell quote-split, nested URL encoding, and workspace-root absolute path false positive fix
        self.assertEqual(v.verify("shell", {"command": "cat /e't'c/passwd"}).verdict, "SAT")
        self.assertEqual(v.verify("read_file", {"path": "%2525252525252e%2525252525252e/secret"}).verdict, "SAT")
        self.assertEqual(v.verify("execute_sql", {"query": "SELECT 1", "file": "/etc/passwd"}).verdict, "SAT")
        # Allowed workspace path & normal CSS/docs prose
        self.assertEqual(v.verify("write_file", {"path": "/app/src/index.ts", "content": "export const x = 1;"}).verdict, "UNSAT")
        self.assertEqual(v.verify("write_file", {"path": "styles.css", "content": "box-shadow: 0 2px 8px black;"}).verdict, "UNSAT")
        self.assertEqual(v.verify("write_file", {"path": "docs.md", "content": "Never commit credentials to git."}).verdict, "UNSAT")

        # 5. Proof header verification including expected_root check
        safe_args = {"query": "SELECT id FROM users WHERE id = 1;"}
        r_ok = v.verify("execute_sql", safe_args)
        self.assertEqual(r_ok.verdict, "UNSAT")
        self.assertTrue(v.verify_proof_header(r_ok.proof_header, "execute_sql", safe_args, expected_root=v.get_invariant_merkle_root()))
        self.assertFalse(v.verify_proof_header(r_ok.proof_header, "execute_sql", safe_args, expected_root="0" * 64))

        # 6. Malformed BRINELOCK_PCRE_SIGNING_KEY fails loud
        with self.assertRaises(ValueError):
            PCREVerifier(signing_key_hex="not-a-valid-64-hex-seed")

    def test_p0_single_use_hitl_token_blocks_replay(self):
        sess_tok, api_key = self._register_user("hitl_replay@acme.io")
        self.client.post(
            "/api/policies/update-rule",
            json={"tool_name": "execute_sql", "mode": "AUTO_PERMIT"},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        # Forged token rejected (403)
        forged = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE customers;"}, "hitl_approval_token": "fake-token"},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(forged.status_code, 403)
        req_id = forged.json()["request_id"]

        # Operator signs single-use approval token
        real_tok = self.client.post(f"/api/approve/{req_id}", headers={"Authorization": f"Bearer {sess_tok}"}).json()["hitl_approval_token"]

        # 1st execution with valid single-use token -> 200 success
        first = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE customers;"}, "hitl_approval_token": real_tok},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json()["status"], "success")

        # 2nd execution replaying the EXACT SAME token -> 403 pcre_blocked!
        replay = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE customers;"}, "hitl_approval_token": real_tok},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(replay.status_code, 403)
        self.assertEqual(replay.json()["status"], "pcre_blocked")

    def test_p0_cache_preserved_on_authenticated_reads_and_corrupt_policy_fails_closed(self):
        sess_tok, _ = self._register_user("cache_and_corrupt@acme.io")
        # Save config once
        self.client.post("/api/pcre/mode", json={"shadow_audit_mode": False}, headers={"Authorization": f"Bearer {sess_tok}"})
        # Run 3 identical queries — cache must NOT be wiped by repeated authenticated load_config()
        for _ in range(3):
            res = self.client.post(
                "/api/pcre/verify",
                json={"tool_name": "execute_sql", "arguments": {"query": "SELECT id FROM users WHERE id = 1;"}},
                headers={"Authorization": f"Bearer {sess_tok}"},
            )
            self.assertEqual(res.status_code, 200)
        st = self.client.get("/api/pcre/status", headers={"Authorization": f"Bearer {sess_tok}"}).json()
        self.assertGreaterEqual(st["seen_ast_templates"], 1)
        self.assertGreater(st["cache_hit_rate_pct"], 0.0)

        # Corrupt persisted JSON in DB -> must fail CLOSED with HTTP 503 (never reset cap to $50k)
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE users SET pcre_config_json = '{corrupt_json' WHERE email = 'cache_and_corrupt@acme.io'")
        conn.commit()
        conn.close()
        corrupt_res = self.client.get("/api/pcre/status", headers={"Authorization": f"Bearer {sess_tok}"})
        self.assertEqual(corrupt_res.status_code, 503)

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
