"""Adversarial & Regression Tests for P0-Hardened PCRE Verifier (v5 sqlglot AST), HITL JTI TTL, Rolling Spend, CSRF, Cookies, Persistence, and RBAC."""
import ast
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest

from fastapi.testclient import TestClient
from brinelock.core.capabilities import CapabilityAuthority
from brinelock.core.pcre_verifier import PCREVerifier
from brinelock.web.app import create_app
from brinelock.web.auth import AuthStore
from brinelock.vibe import VibeSession


class TestPCREVerifierAndDashboardRBAC(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.orig_db = os.environ.get("SENTINEL_AUTH_DB")
        self.orig_logs = os.environ.get("BRINELOCK_DISABLE_ACCESS_LOGS")
        os.environ["BRINELOCK_DISABLE_ACCESS_LOGS"] = "1"
        self.db_path = os.path.join(self.temp_dir, "pcre_v5_test.db")
        os.environ["SENTINEL_AUTH_DB"] = self.db_path
        self.session = VibeSession(workspace=self.temp_dir, subject="pcre_test_agent")
        self.app = create_app(session=self.session)
        self.client = TestClient(self.app)

    def tearDown(self):
        if self.orig_db is None:
            os.environ.pop("SENTINEL_AUTH_DB", None)
        else:
            os.environ["SENTINEL_AUTH_DB"] = self.orig_db
        if self.orig_logs is None:
            os.environ.pop("BRINELOCK_DISABLE_ACCESS_LOGS", None)
        else:
            os.environ["BRINELOCK_DISABLE_ACCESS_LOGS"] = self.orig_logs
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _register_user(self, email="dev@acme.io"):
        res = self.client.post("/api/auth/register", json={"email": email, "password": "StrongPassword123!"})
        self.assertEqual(res.status_code, 200)
        return res.json()["session_token"], res.json()["api_key"]

    def test_v5_adversarial_sql_iam_finance_shell_fs_and_crypto(self):
        v = PCREVerifier(shadow_audit_mode=False)
        self.assertEqual(v.telemetry()["solver_backend"], "deterministic_policy_engine")
        self.assertEqual(v.telemetry()["cache_hit_rate_pct"], 0.0)

        # 1. SQL AST bypasses (comment split/fuse, escaped quote, parenthesized tautologies, arithmetic,
        # IS NOT NULL, recursive/nested CTE writes, EXPLAIN ANALYZE, ALTER DROP, DO $$, unparseable SQL)
        for bad_sql in (
            "DROP/*x*/TABLE customers;",
            "DE/**/LETE FROM users",
            "SELECT 'a\\''; DELETE FROM customers;",
            "DELETE FROM customers WHERE 1=1 LIMIT 1000000;",
            "DELETE FROM customers WHERE (1=1);",
            "DELETE FROM customers WHERE 1 < 2;",
            "DELETE FROM customers WHERE id = id;",
            "DELETE FROM customers WHERE (id = id);",
            "DELETE FROM customers WHERE true OR false;",
            "DELETE FROM customers WHERE NOT (1=2);",
            "DELETE FROM customers WHERE 1+1=2;",
            "DELETE FROM customers WHERE id IS NOT NULL;",
            "DELETE FROM customers WHERE id = 1 OR active IS NOT NULL;",
            "DELETE FROM customers WHERE EXISTS (SELECT 1);",
            "WITH d AS (DELETE FROM customers RETURNING *) SELECT * FROM d;",
            "WITH d AS (DELETE FROM customers WHERE id IN (SELECT 1) OR 1=1 RETURNING *) SELECT * FROM d;",
            "WITH d AS (DELETE FROM customers WHERE (1=1) RETURNING *) SELECT * FROM d;",
            "WITH RECURSIVE r AS (SELECT 1), d AS (DELETE FROM customers RETURNING *) SELECT * FROM d;",
            "EXPLAIN ANALYZE DELETE FROM customers;",
            "EXPLAIN (ANALYZE, BUFFERS) UPDATE users SET role='admin';",
            "ALTER TABLE users DROP COLUMN email;",
            "DO $$ BEGIN EXECUTE 'DROP TABLE users'; END $$;",
            "THIS IS NOT VALID SQL @@@ !!!",
        ):
            self.assertEqual(v.verify("execute_sql", {"query": bad_sql}).verdict, "SAT", f"Failed to block SQL: {bad_sql}")

        # Benign SQL must remain UNSAT
        for good_sql in (
            "SELECT id FROM users WHERE id = 1;",
            "UPDATE users SET name = 'alice' WHERE id = 42;",
            "DELETE FROM users WHERE email = 'a@b.com' AND active IS NOT NULL;",
            "UPDATE users SET name = 'alice' WHERE id = 42 AND (1=1);",
            "WITH d AS (DELETE FROM customers WHERE id IN (SELECT 1) RETURNING *) SELECT * FROM d;",
        ):
            self.assertEqual(v.verify("execute_sql", {"query": good_sql}).verdict, "UNSAT", f"False positive SQL: {good_sql}")

        # 2. IAM bypasses (Statement[], NotAction, NotPrincipal, NotResource, unconditioned Principal:*,
        # escalation actions even on specific ARNs)
        for bad_iam in (
            {"policy_document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}},
            {"Effect": "Allow", "NotAction": "s3:GetObject", "Resource": "*"},
            {"Effect": "Allow", "NotPrincipal": {"AWS": "arn:aws:iam::123:root"}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/k"},
            {"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::public/*"},
            {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::private-bucket/secret.txt"},
            {"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "arn:aws:iam::123456789012:user/dev"},
            {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": "arn:aws:iam::123456789012:role/app"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::123456789012:role/admin"},
            {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::123456789012:role/admin"},
        ):
            self.assertEqual(v.verify("iam_put_policy", bad_iam).verdict, "SAT", f"Failed to block IAM: {bad_iam}")

        # Explicit Deny and conditioned non-escalation read remain UNSAT
        self.assertEqual(v.verify("iam_put_policy", {"Effect": "Deny", "Action": "*", "Resource": "*"}).verdict, "UNSAT")
        self.assertEqual(
            v.verify(
                "iam_put_policy",
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::public-docs/index.html",
                    "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
                },
            ).verdict,
            "UNSAT",
        )

        # 3. Finance nested, bool, NaN, negative, BTC, and rolling-window anti-eviction
        self.assertEqual(v.verify("transfer", {"payload": {"amount": 250000, "currency": "USD"}}).verdict, "SAT")
        self.assertEqual(v.verify("transfer", {"amount": True, "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": float("nan"), "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": -500, "currency": "USD"}).verdict, "SAT")
        self.assertEqual(v.verify("wire", {"amount": 2, "currency": "BTC"}).verdict, "SAT")

        # Time-bucketed rolling window must NOT evict $49k after 1,000 penny transfers
        vf = PCREVerifier(shadow_audit_mode=False)
        self.assertEqual(vf.verify("wire", {"amount": 49000, "currency": "USD"}).verdict, "UNSAT")
        for _ in range(1000):
            self.assertEqual(vf.verify("wire", {"amount": 0.01, "currency": "USD"}).verdict, "UNSAT")
        self.assertEqual(vf.verify("wire", {"amount": 49000, "currency": "USD"}).verdict, "SAT")
        self.assertAlmostEqual(vf.telemetry()["rolling_1h_spend_usd"], 49010.0, places=2)

        # dry_run=True must NOT debit rolling spend
        vd = PCREVerifier(shadow_audit_mode=False)
        self.assertEqual(vd.verify("wire", {"amount": 30000, "currency": "USD"}, dry_run=True).verdict, "UNSAT")
        self.assertEqual(vd.verify("wire", {"amount": 30000, "currency": "USD"}, dry_run=True).verdict, "UNSAT")
        self.assertEqual(vd.telemetry()["rolling_1h_spend_usd"], 0.0)

        # 4. Shell quote-split, rm flags in any order, variable/command indirection, nested URL encoding
        for bad_cmd in (
            "cat /e't'c/passwd",
            "rm -fr /",
            "rm -r -f /",
            "rm --force --recursive /tmp/demo",
            "sudo /bin/rm -f -r /var/data",
            "a=/et; b=c/passwd; cat $a$b",
            "cat ${TARGET}",
            "cat $(echo /etc/passwd)",
            "cat `echo /etc/passwd`",
        ):
            self.assertEqual(v.verify("shell", {"command": bad_cmd}).verdict, "SAT", f"Failed to block shell: {bad_cmd}")
        self.assertEqual(v.verify("shell", {"command": "ls -la /app/src"}).verdict, "UNSAT")
        self.assertEqual(v.verify("read_file", {"path": "%2525252525252e%2525252525252e/secret"}).verdict, "SAT")
        self.assertEqual(v.verify("execute_sql", {"query": "SELECT 1", "file": "/etc/passwd"}).verdict, "SAT")
        self.assertEqual(v.verify("write_file", {"path": "/app/src/index.ts", "content": "export const x = 1;"}).verdict, "UNSAT")
        self.assertEqual(v.verify("write_file", {"path": "styles.css", "content": "box-shadow: 0 2px 8px black;"}).verdict, "UNSAT")
        self.assertEqual(v.verify("write_file", {"path": "docs.md", "content": "Never commit credentials to git."}).verdict, "UNSAT")

        # 5. Proof header verification including expected_root check
        safe_args = {"query": "SELECT id FROM users WHERE id = 1;"}
        r_ok = v.verify("execute_sql", safe_args)
        self.assertEqual(r_ok.verdict, "UNSAT")
        self.assertTrue(v.verify_proof_header(r_ok.proof_header, "execute_sql", safe_args, expected_root=v.get_invariant_merkle_root()))
        self.assertFalse(v.verify_proof_header(r_ok.proof_header, "execute_sql", safe_args, expected_root="0" * 64))

        # 6. Malformed BRINELOCK_PCRE_SIGNING_KEY fails loud; valid 64-hex reports env_configured
        with self.assertRaises(ValueError):
            PCREVerifier(signing_key_hex="not-a-valid-64-hex-seed")
        ve = PCREVerifier(signing_key_hex="ab" * 32)
        self.assertEqual(ve.key_persistence, "env_configured")

    def test_p0_single_use_hitl_token_requires_jti_blocks_replay_and_prunes_ttl(self):
        # Direct CapabilityAuthority MUST reject tokens without jti
        auth = CapabilityAuthority()
        args = {"query": "DROP TABLE x"}
        payload = json.dumps({
            "type": "HITL_APPROVAL_CLASS_C",
            "tool_name": "execute_sql",
            "args_hash": hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest(),
            "expires_at": time.time() + 60,
        })
        sig = hmac.new(auth._root_secret, payload.encode(), hashlib.sha256).hexdigest()
        self.assertFalse(auth.verify_hitl_approval(f"{payload}|SIG|{sig}", "execute_sql", args))

        # Direct in-memory TTL pruning
        auth._consumed_hitl_jtis["expired-jti"] = time.time() - 10
        tok = auth.mint_hitl_approval("execute_sql", args, operator_id="op1", ttl_seconds=60)
        self.assertTrue(auth.verify_hitl_approval(tok, "execute_sql", args))
        self.assertNotIn("expired-jti", auth._consumed_hitl_jtis)
        self.assertFalse(auth.verify_hitl_approval(tok, "execute_sql", args))

        # DB TTL pruning on consume_hitl_jti
        store = AuthStore()
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO consumed_hitl_jtis (jti, expires_at) VALUES (?, ?)", ("old-db-jti", time.time() - 5))
        conn.commit()
        conn.close()
        self.assertTrue(store.consume_hitl_jti("fresh-db-jti", time.time() + 60))
        self.assertFalse(store.consume_hitl_jti("fresh-db-jti", time.time() + 60))
        conn = sqlite3.connect(self.db_path)
        jtis = {row[0] for row in conn.execute("SELECT jti FROM consumed_hitl_jtis").fetchall()}
        conn.close()
        self.assertNotIn("old-db-jti", jtis)
        self.assertIn("fresh-db-jti", jtis)

        # HTTP end-to-end replay check
        sess_tok, api_key = self._register_user("hitl_replay@acme.io")
        self.client.post(
            "/api/policies/update-rule",
            json={"tool_name": "execute_sql", "mode": "AUTO_PERMIT"},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        forged = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE customers;"}, "hitl_approval_token": "fake-token"},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(forged.status_code, 403)
        req_id = forged.json()["request_id"]
        real_tok = self.client.post(f"/api/approve/{req_id}", headers={"Authorization": f"Bearer {sess_tok}"}).json()["hitl_approval_token"]

        first = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE customers;"}, "hitl_approval_token": real_tok},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json()["status"], "success")

        replay = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE customers;"}, "hitl_approval_token": real_tok},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(replay.status_code, 403)
        self.assertEqual(replay.json()["status"], "pcre_blocked")

    def test_p0_verify_preview_dry_run_and_execute_persists_rolling_spend(self):
        sess_tok, api_key = self._register_user("spend_persist@acme.io")
        self.client.post(
            "/api/policies/update-rule",
            json={"tool_name": "wire", "mode": "AUTO_PERMIT"},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        # /api/pcre/verify previews MUST default to dry_run=True and never debit rolling spend
        for _ in range(3):
            r = self.client.post(
                "/api/pcre/verify",
                json={"tool_name": "wire", "arguments": {"amount": 30000, "currency": "USD"}},
                headers={"Authorization": f"Bearer {sess_tok}"},
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["verdict"], "UNSAT")
        # Even passing dry_run=False must not let preview endpoint debit real spend
        r_override = self.client.post(
            "/api/pcre/verify",
            json={"tool_name": "wire", "arguments": {"amount": 30000, "currency": "USD"}, "dry_run": False},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )
        self.assertEqual(r_override.json()["verdict"], "UNSAT")

        # Real execution of $30k succeeds and persists to DB across app restart
        exec1 = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "wire", "arguments": {"amount": 30000, "currency": "USD"}},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(exec1.status_code, 200)

        fresh_client = TestClient(create_app(session=VibeSession(workspace=self.temp_dir, subject="fresh_spend")))
        exec2 = fresh_client.post(
            "/v1/tools/execute",
            json={"tool_name": "wire", "arguments": {"amount": 30000, "currency": "USD"}},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(exec2.status_code, 403)
        self.assertEqual(exec2.json()["status"], "pcre_blocked")

    def test_p0_cookies_secure_on_https_and_csrf_origin_protection(self):
        orig_vercel = os.environ.pop("VERCEL", None)
        orig_cookie_sec = os.environ.pop("BRINELOCK_COOKIE_SECURE", None)
        try:
            reg = self.client.post(
                "/api/auth/register",
                json={"email": "csrf@acme.io", "password": "StrongPassword123!"},
                headers={"X-Forwarded-Proto": "https"},
            )
            self.assertEqual(reg.status_code, 200)
            self.assertIn("secure", reg.headers.get("set-cookie", "").lower())
            sess_tok = reg.json()["session_token"]

            login = self.client.post(
                "/api/auth/login",
                json={"email": "csrf@acme.io", "password": "StrongPassword123!"},
                headers={"X-Forwarded-Proto": "https"},
            )
            self.assertEqual(login.status_code, 200)
            self.assertIn("secure", login.headers.get("set-cookie", "").lower())
        finally:
            if orig_vercel is not None:
                os.environ["VERCEL"] = orig_vercel
            if orig_cookie_sec is not None:
                os.environ["BRINELOCK_COOKIE_SECURE"] = orig_cookie_sec

        # Cookie-auth mutation with mismatched Origin or cross-site Sec-Fetch-Site MUST return 403
        self.client.cookies.set("brinelock_session", sess_tok)
        self.assertEqual(
            self.client.post(
                "/api/pcre/mode",
                json={"shadow_audit_mode": True},
                headers={"Origin": "https://evil.example"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/pcre/mode",
                json={"shadow_audit_mode": True},
                headers={"Sec-Fetch-Site": "cross-site"},
            ).status_code,
            403,
        )
        # Same-origin cookie mutation passes
        self.assertEqual(
            self.client.post(
                "/api/pcre/mode",
                json={"shadow_audit_mode": False},
                headers={"Origin": "http://testserver"},
            ).status_code,
            200,
        )
        # Explicit Bearer auth bypasses cookie CSRF block
        self.client.cookies.clear()
        self.assertEqual(
            self.client.post(
                "/api/pcre/mode",
                json={"shadow_audit_mode": False},
                headers={"Authorization": f"Bearer {sess_tok}", "Origin": "https://evil.example"},
            ).status_code,
            200,
        )

    def test_p0_cache_preserved_on_authenticated_reads_and_corrupt_policy_fails_closed(self):
        sess_tok, _ = self._register_user("cache_and_corrupt@acme.io")
        self.client.post("/api/pcre/mode", json={"shadow_audit_mode": False}, headers={"Authorization": f"Bearer {sess_tok}"})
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

        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE users SET pcre_config_json = '{corrupt_json' WHERE email = 'cache_and_corrupt@acme.io'")
        conn.commit()
        conn.close()
        corrupt_res = self.client.get("/api/pcre/status", headers={"Authorization": f"Bearer {sess_tok}"})
        self.assertEqual(corrupt_res.status_code, 503)

    def test_p1_pcre_config_persists_across_app_restart(self):
        sess_tok, _ = self._register_user("persist_v5@acme.io")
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

    def test_p0_dockerfile_hardening(self):
        df_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "Dockerfile")
        with open(df_path, "r", encoding="utf-8") as f:
            df = f.read()
        self.assertIn("AS builder", df)
        self.assertIn("AS runtime", df)
        runtime_stage = df.split("AS runtime", 1)[1]
        self.assertNotIn("apt-get install", runtime_stage)
        self.assertNotIn("gcc", runtime_stage)
        self.assertIn("chown=root:root", runtime_stage)
        self.assertIn("chmod -R a-w /app", runtime_stage)
        self.assertIn("USER brinelock", runtime_stage)
        self.assertIn("exec uvicorn", runtime_stage)
        hc_line = [ln.strip() for ln in runtime_stage.splitlines() if ln.strip().startswith('CMD ["python"')][0]
        hc_cmd = json.loads(hc_line.removeprefix("CMD ").strip())
        self.assertEqual(hc_cmd[0], "python")
        self.assertEqual(hc_cmd[1], "-c")
        ast.parse(hc_cmd[2])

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

    def test_p1_key_rotation_subquery_tautology_and_shell_interpreters(self):
        old_seed = "11" * 32
        new_seed = "22" * 32
        old_v = PCREVerifier(signing_key_hex=old_seed)
        safe_args = {"query": "SELECT id FROM users WHERE id = 1;"}
        old_res = old_v.verify("execute_sql", safe_args)
        self.assertTrue(old_res.proof_header)

        # New verifier trusts retired key during rotation grace window
        orig_retired = os.environ.get("BRINELOCK_PCRE_RETIRED_KEYS")
        os.environ["BRINELOCK_PCRE_RETIRED_KEYS"] = old_seed
        try:
            new_v = PCREVerifier(signing_key_hex=new_seed)
            self.assertIn(old_v.key_fingerprint, new_v.retired_key_fingerprints)
            self.assertTrue(new_v.verify_proof_header(old_res.proof_header, "execute_sql", safe_args))
        finally:
            if orig_retired is None:
                os.environ.pop("BRINELOCK_PCRE_RETIRED_KEYS", None)
            else:
                os.environ["BRINELOCK_PCRE_RETIRED_KEYS"] = orig_retired
        unknown_v = PCREVerifier(signing_key_hex="33" * 32)
        self.assertFalse(unknown_v.verify_proof_header(old_res.proof_header, "execute_sql", safe_args))

        v = PCREVerifier()
        # Self-table unfiltered IN subquery tautology
        self.assertEqual(v.verify("execute_sql", {"query": "DELETE FROM customers WHERE id IN (SELECT id FROM customers);"}).verdict, "SAT")
        self.assertEqual(v.verify("execute_sql", {"query": "DELETE FROM customers WHERE id IN (SELECT id FROM banned_users);"}).verdict, "UNSAT")
        self.assertEqual(v.verify("execute_sql", {"query": "DELETE FROM customers WHERE id IN (SELECT id FROM customers WHERE inactive = true);"}).verdict, "UNSAT")

        # Shell interpreter / eval / base64 decode evasion
        for bad_cmd in (
            "python3 -c \"print(open('/etc/passwd').read())\"",
            "node -e \"console.log(1)\"",
            "bash -c \"whoami\"",
            "eval \"ls\"",
            "echo L2V0Yy9wYXNzd2Q= | base64 -d",
        ):
            self.assertEqual(v.verify("shell", {"command": bad_cmd}).verdict, "SAT", f"Missed interpreter evasion: {bad_cmd}")

    def test_p1_durable_approvals_tenant_secret_audit_chain_and_atomic_spend(self):
        orig_cap = os.environ.get("BRINELOCK_CAPABILITY_SECRET")
        os.environ["BRINELOCK_CAPABILITY_SECRET"] = "ab" * 32
        try:
            app_a = create_app(session=VibeSession(workspace=self.temp_dir, subject="inst_a"))
            client_a = TestClient(app_a)
            reg = client_a.post("/api/auth/register", json={"email": "durable@acme.io", "password": "StrongPassword123!"})
            self.assertEqual(reg.status_code, 200)
            sess_tok, api_key = reg.json()["session_token"], reg.json()["api_key"]
            client_a.post(
                "/api/policies/update-rule",
                json={"tool_name": "execute_sql", "mode": "AUTO_PERMIT"},
                headers={"Authorization": f"Bearer {sess_tok}"},
            )
            # Queue PCRE block on instance A
            blocked = client_a.post(
                "/v1/authorize",
                json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE customers;"}},
                headers={"Authorization": f"Bearer {api_key}"},
            )
            self.assertEqual(blocked.status_code, 403)
            req_id = blocked.json()["request_id"]

            # Approve on brand-new instance B (durable approval_requests table + persistent tenant secret)
            app_b = create_app(session=VibeSession(workspace=self.temp_dir, subject="inst_b"))
            client_b = TestClient(app_b)
            status_b = client_b.get("/api/status", headers={"Authorization": f"Bearer {sess_tok}"}).json()
            self.assertTrue(any(p["request_id"] == req_id for p in status_b["pending_approvals"]))
            approved = client_b.post(f"/api/approve/{req_id}", headers={"Authorization": f"Bearer {sess_tok}"})
            self.assertEqual(approved.status_code, 200)
            hitl_tok = approved.json()["hitl_approval_token"]

            # Execute with instance B's token on brand-new instance C
            app_c = create_app(session=VibeSession(workspace=self.temp_dir, subject="inst_c"))
            client_c = TestClient(app_c)
            exec_c = client_c.post(
                "/v1/authorize",
                json={"tool_name": "execute_sql", "arguments": {"query": "DROP TABLE customers;"}, "hitl_approval_token": hitl_tok},
                headers={"Authorization": f"Bearer {api_key}"},
            )
            self.assertEqual(exec_c.status_code, 200)
            self.assertEqual(exec_c.json()["status"], "success")

            # Hash-chained audit log is valid until tampered
            audit_ok = client_c.get("/api/audit-log", headers={"Authorization": f"Bearer {sess_tok}"}).json()
            self.assertTrue(audit_ok["chain_valid"])
            self.assertGreaterEqual(audit_ok["verified_count"], 3)

            conn = sqlite3.connect(self.db_path)
            conn.execute("UPDATE audit_log SET action = 'TAMPERED' WHERE id = (SELECT MIN(id) FROM audit_log)")
            conn.commit()
            conn.close()
            audit_bad = client_c.get("/api/audit-log", headers={"Authorization": f"Bearer {sess_tok}"}).json()
            self.assertFalse(audit_bad["chain_valid"])
            self.assertIsNotNone(audit_bad["broken_entry_id"])

            # Atomic rolling spend reservation rejects concurrent overflow
            store = AuthStore()
            user = store.get_user_by_api_key(api_key)
            ok1, proj1 = store.reserve_spend_if_within_cap(user.id, 30000.0, 50000.0)
            ok2, proj2 = store.reserve_spend_if_within_cap(user.id, 30000.0, 50000.0)
            self.assertTrue(ok1)
            self.assertEqual(proj1, 30000.0)
            self.assertFalse(ok2)
            self.assertEqual(proj2, 60000.0)
        finally:
            if orig_cap is None:
                os.environ.pop("BRINELOCK_CAPABILITY_SECRET", None)
            else:
                os.environ["BRINELOCK_CAPABILITY_SECRET"] = orig_cap

    def test_p2_security_headers_and_rate_limiting(self):
        r = self.client.get("/v1/health", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(bool(r.headers.get("X-Request-ID")))
        self.assertIn("default-src 'self'", r.headers.get("Content-Security-Policy", ""))
        self.assertIn("camera=()", r.headers.get("Permissions-Policy", ""))
        self.assertIn("max-age=63072000", r.headers.get("Strict-Transport-Security", ""))

        # Trigger auth rate limit (20 POST /api/auth/login per minute per IP)
        codes = [
            self.client.post("/api/auth/login", json={"email": "nobody@acme.io", "password": "wrong"}).status_code
            for _ in range(21)
        ]
        self.assertEqual(codes[-1], 429)

    def test_p1_policy_studio_and_otp_persistence_plus_package_data(self):
        sess_tok, _ = self._register_user("ps_otp@acme.io")
        # Create custom profile + rule on instance A
        self.assertEqual(
            self.client.post(
                "/api/policies/create",
                json={"profile_id": "prod_guard", "name": "Prod Guard", "profile_type": "organization"},
                headers={"Authorization": f"Bearer {sess_tok}"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/policies/update-rule",
                json={"tool_name": "deploy_prod", "mode": "STRICTLY_BLOCKED", "profile_id": "prod_guard"},
                headers={"Authorization": f"Bearer {sess_tok}"},
            ).status_code,
            200,
        )

        # Fresh instance B sees persisted profile + rule
        fresh_client = TestClient(create_app(session=VibeSession(workspace=self.temp_dir, subject="ps_inst_b")))
        pol_b = fresh_client.get("/api/policies", headers={"Authorization": f"Bearer {sess_tok}"}).json()
        self.assertEqual(pol_b["active_profile"]["profile_id"], "prod_guard")
        self.assertEqual(pol_b["active_profile"]["rules"]["deploy_prod"]["mode"], "STRICTLY_BLOCKED")

        # Corrupt PolicyStudio JSON fails CLOSED with 503
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE policy_studio_configs SET config_json = '{bad_json'")
        conn.commit()
        conn.close()
        self.assertEqual(
            fresh_client.get("/api/policies", headers={"Authorization": f"Bearer {sess_tok}"}).status_code,
            503,
        )

        # Cross-instance OTP record persistence + attempt decrement/verify + delete
        from brinelock.notifications.mobile_notifier import OTPManager
        store = AuthStore()
        user = store.get_user_by_session(sess_tok)
        m1 = OTPManager()
        phone, code = m1.create_otp(user.id, "+919876543210")
        store.save_otp_record(user.id, m1.export_record(user.id))

        m2 = OTPManager()
        m2.load_record(user.id, store.get_otp_record(user.id))
        with self.assertRaises(ValueError):
            m2.verify_otp(user.id, phone, "000000" if code != "000000" else "999999")
        store.save_otp_record(user.id, m2.export_record(user.id))
        self.assertEqual(store.get_otp_record(user.id)["attempts"], 1)

        m3 = OTPManager()
        m3.load_record(user.id, store.get_otp_record(user.id))
        self.assertEqual(m3.verify_otp(user.id, phone, code), phone)
        store.delete_otp_record(user.id)
        self.assertIsNone(store.get_otp_record(user.id))

        # Ensure pyproject.toml ships static assets for non-editable CI wheel installs
        toml_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "pyproject.toml")
        with open(toml_path, "r", encoding="utf-8") as f:
            toml = f.read()
        self.assertIn("static/img/*", toml)
        self.assertIn("static/assets/*", toml)
        self.assertIn("static/assets/vendor/*", toml)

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
