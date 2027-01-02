"""Tests for Security Audit Fixes, Public User Counter, and Admin God Mode."""
import os
import shutil
import tempfile
import unittest
import uuid

from fastapi.testclient import TestClient
from brinelock.web.app import create_app
from brinelock.vibe import VibeSession
from brinelock.shadow.cow_fs import CowFilesystem
from brinelock.core.exceptions import CapabilityCaveatViolationError


class TestSecurityAuditAndAdmin(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.orig_db = os.environ.get("SENTINEL_AUTH_DB")
        self.db_path = os.path.join(self.temp_dir, "audit_test.db")
        os.environ["SENTINEL_AUTH_DB"] = self.db_path
        self.session = VibeSession(workspace=self.temp_dir, subject="security_test_agent")
        self.app = create_app(session=self.session)
        self.client = TestClient(self.app)

    def tearDown(self):
        if self.orig_db is None:
            os.environ.pop("SENTINEL_AUTH_DB", None)
        else:
            os.environ["SENTINEL_AUTH_DB"] = self.orig_db
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_security_headers_and_motion_assets(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertIn("brinelock-motion.js", res.text)
        self.assertIn("brinelock-motion.css", res.text)

        js_res = self.client.get("/static/assets/brinelock-motion.js")
        self.assertEqual(js_res.status_code, 200)
        self.assertIn("application/javascript", js_res.headers.get("content-type", ""))

        css_res = self.client.get("/static/assets/brinelock-motion.css")
        self.assertEqual(css_res.status_code, 200)
        self.assertIn("text/css", css_res.headers.get("content-type", ""))

    def test_public_user_counter_and_admin_god_mode(self):
        # Initially 0 users in fresh DB
        stats0 = self.client.get("/api/stats/public").json()
        self.assertEqual(stats0["total_users"], 0)

        # Register User #1 (founder / id=1 is admin)
        r1 = self.client.post(
            "/api/auth/register",
            json={"email": "founder@brinelock.dev", "password": "StrongPassword123!"},
        )
        self.assertEqual(r1.status_code, 200)
        founder_tok = r1.json()["session_token"]

        # Register User #2 (regular user)
        r2 = self.client.post(
            "/api/auth/register",
            headers={"Origin": "http://testserver"},
            json={"email": "member@acme.org", "password": "StrongPassword123!"},
        )
        self.assertEqual(r2.status_code, 200)
        member_tok = r2.json()["session_token"]

        # Public counter reflects 2 registered users
        stats2 = self.client.get("/api/stats/public").json()
        self.assertEqual(stats2["total_users"], 2)

        # Regular user (#2) is blocked from Admin God Mode (403)
        forbidden_res = self.client.get(
            "/api/admin/users",
            headers={"Authorization": f"Bearer {member_tok}"},
        )
        self.assertEqual(forbidden_res.status_code, 403)

        # Founder / Admin (#1) can access Admin God Mode and inspect users
        admin_res = self.client.get(
            "/api/admin/users",
            headers={"Authorization": f"Bearer {founder_tok}"},
        )
        self.assertEqual(admin_res.status_code, 200)
        payload = admin_res.json()
        self.assertEqual(payload["total_users"], 2)
        self.assertEqual(len(payload["users"]), 2)
        # Ensure password_hash and salt are never leaked
        for u in payload["users"]:
            self.assertNotIn("password_hash", u)
            self.assertNotIn("salt", u)

        # Admin can upgrade user #2 plan to enterprise
        up_res = self.client.post(
            "/api/admin/users/2/plan",
            json={"plan": "enterprise"},
            headers={"Authorization": f"Bearer {founder_tok}"},
        )
        self.assertEqual(up_res.status_code, 200)
        self.assertEqual(up_res.json()["user"]["plan"], "enterprise")

    def test_session_revoked_in_db_on_logout(self):
        r = self.client.post(
            "/api/auth/register",
            json={"email": f"logout_{uuid.uuid4().hex[:6]}@example.com", "password": "StrongPassword123!"},
        )
        sess_tok = r.json()["session_token"]
        me1 = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {sess_tok}"}).json()
        self.assertTrue(me1["authenticated"])

        # Logout with cookie revokes session in DB
        self.client.cookies.set("brinelock_session", sess_tok)
        self.client.post("/api/auth/logout")

        me2 = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {sess_tok}"}).json()
        self.assertFalse(me2["authenticated"])

    def test_cross_tenant_telegram_webhook_hijack_blocked(self):
        # Register victim user and link Telegram chat_id "111111"
        r = self.client.post(
            "/api/auth/register",
            json={"email": "victim@acme.org", "password": "StrongPassword123!"},
        )
        sess_tok = r.json()["session_token"]
        api_key = r.json()["api_key"]
        self.client.post(
            "/api/profile/update",
            json={"telegram_chat_id": "111111", "preferred_channel": "telegram"},
            headers={"Authorization": f"Bearer {sess_tok}"},
        )

        # Trigger an R3 tool call that halts for approval
        exec_res = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "stripe_issue_refund", "arguments": {"amount": 900}},
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(exec_res.status_code, 200)
        req_id = exec_res.json()["request_id"]

        # Attacker with different Telegram chat_id ("999999") attempts to approve victim's request
        prev_tg_secret = os.environ.get("TELEGRAM_WEBHOOK_SECRET")
        os.environ["TELEGRAM_WEBHOOK_SECRET"] = "test-tg-webhook-secret"
        try:
            attack_res = self.client.post(
                "/api/webhooks/telegram",
                json={"message": {"chat": {"id": "999999"}, "text": f"/approve {req_id}"}},
                headers={"X-Telegram-Bot-Api-Secret-Token": "test-tg-webhook-secret"},
            )
            self.assertEqual(attack_res.status_code, 403)

            # Legitimate owner ("111111") approves successfully
            ok_res = self.client.post(
                "/api/webhooks/telegram",
                json={"message": {"chat": {"id": "111111"}, "text": f"/approve {req_id}"}},
                headers={"X-Telegram-Bot-Api-Secret-Token": "test-tg-webhook-secret"},
            )
            self.assertEqual(ok_res.status_code, 200)
        finally:
            if prev_tg_secret is None:
                os.environ.pop("TELEGRAM_WEBHOOK_SECRET", None)
            else:
                os.environ["TELEGRAM_WEBHOOK_SECRET"] = prev_tg_secret
        self.assertEqual(ok_res.json()["status"], "approved")

    def test_cow_fs_and_vibe_path_traversal_blocked(self):
        cow = CowFilesystem(lower_dir=self.temp_dir)
        with self.assertRaises(ValueError):
            cow.write_file("../../outside.txt", "pwned")

        with self.assertRaises(CapabilityCaveatViolationError):
            self.session.run("write_file", path="../../outside.txt", content="pwned")


if __name__ == "__main__":
    unittest.main()
