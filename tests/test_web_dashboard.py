"""
Unit Tests for Sentinel Commercial Web Platform Endpoints
"""

import unittest
import tempfile
import shutil
import uuid
import os

try:
    import fastapi
    from fastapi.testclient import TestClient
    from brinelock.web.app import create_app
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False
    TestClient = None
    create_app = None

from brinelock.vibe import VibeSession


@unittest.skipUnless(HAS_FASTAPI, "FastAPI/httpx not installed in test environment")
class TestWebPlatform(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.session = VibeSession(workspace=self.temp_dir, subject="test_dashboard_agent")
        self.app = create_app(session=self.session)
        self.client = TestClient(self.app)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_get_marketing_landing_page(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("BrineLock", response.text)
        self.assertIn("Safety Switch", response.text)

    def test_get_dashboard_page(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertIn("BrineLock Console", response.text)
        self.assertIn("Class C Approvals", response.text)
        self.assertIn("Generate New Key", response.text)
        self.assertNotIn("Rotate Key", response.text)

    def test_dashboard_resilience_and_accessibility_markup(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)
        html = response.text
        for marker in (
            'id="stale-banner"',
            'id="tab-overview"',
            'id="activity-status"',
            'const DIALOG_IDS',
            "btn.addEventListener('keydown'",
            "confirm('Undo the last committed operation?')",
        ):
            self.assertIn(marker, html)

    def test_get_status_api(self):
        self.session.run("write_file", path="demo.txt", content="sample")
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("session", data)
        self.assertEqual(data["session"]["subject"], "test_dashboard_agent")
        self.assertEqual(len(data["entries"]), 1)

    def test_undo_api_endpoint(self):
        # Unauthenticated /api/undo MUST fail closed with 401
        unauth = self.client.post("/api/undo")
        self.assertEqual(unauth.status_code, 401)

        # Authenticated tenant can invoke /api/undo cleanly
        reg = self.client.post(
            "/api/auth/register",
            json={"email": f"undo_{uuid.uuid4().hex[:8]}@example.com", "password": "StrongPass123!"},
        )
        self.assertEqual(reg.status_code, 200)
        tok = reg.json()["session_token"]
        res = self.client.post("/api/undo", headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("status", res.json())

    def test_generate_api_keys_requires_auth(self):
        # Unauthenticated request must return 401
        res = self.client.post("/api/keys/generate")
        self.assertEqual(res.status_code, 401)

        # Register/login and verify authenticated key generation works
        reg = self.client.post("/api/auth/register", json={"email": f"auth_test_{uuid.uuid4().hex[:8]}@example.com", "password": "StrongPass123!"})
        self.assertEqual(reg.status_code, 200)
        res2 = self.client.post("/api/keys/generate", headers={"Origin": "http://testserver"})
        self.assertEqual(res2.status_code, 200)
        self.assertTrue(res2.json()["key"].startswith("brinelock_live_") or res2.json()["key"].startswith("sentinel_live_"))
        me = self.client.get("/api/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["primary_api_key"], res2.json()["key"])
        self.assertGreaterEqual(len(me.json()["api_keys"]), 2)
        self.assertTrue(all(k["is_active"] for k in me.json()["api_keys"]))

    def test_google_auth_status_endpoint(self):
        res = self.client.get("/api/auth/google/status")
        self.assertEqual(res.status_code, 200)
        self.assertIn("login_url", res.json())

    def test_checkout_session(self):
        res = self.client.post("/api/checkout/session", json={"plan": "pro_19_mo"})
        self.assertEqual(res.status_code, 501)
        data = res.json()
        self.assertNotIn("cs_test_", str(data))

    def test_simulations_and_demos_removed(self):
        self.assertEqual(self.client.post("/api/simulate/injection").status_code, 404)
        self.assertEqual(self.client.post("/api/demo/seed").status_code, 404)
        self.assertEqual(self.client.post("/api/demo/cyber-sim").status_code, 404)

    def test_mcp_config_endpoint(self):
        res = self.client.get("/api/mcp/config")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("mcpServers", data)
        self.assertIn("brinelock", data["mcpServers"])
        self.assertIn("sentinel", data["mcpServers"])

    def test_google_auth_login_redirect_flow(self):
        # 1. Without credentials configured, returns 503
        os.environ.pop("GOOGLE_CLIENT_ID", None)
        os.environ.pop("GOOGLE_CLIENT_SECRET", None)
        res1 = self.client.get("/api/auth/google/login", follow_redirects=False)
        self.assertEqual(res1.status_code, 503)

        # 2. With credentials configured, redirects to accounts.google.com
        os.environ["GOOGLE_CLIENT_ID"] = "mock_client_id.apps.googleusercontent.com"
        os.environ["GOOGLE_CLIENT_SECRET"] = "mock_client_secret"
        try:
            res2 = self.client.get("/api/auth/google/login", follow_redirects=False)
            self.assertEqual(res2.status_code, 307)
            location = res2.headers.get("location", "")
            self.assertTrue(location.startswith("https://accounts.google.com/o/oauth2/v2/auth"))
            self.assertIn("client_id=mock_client_id.apps.googleusercontent.com", location)
            self.assertIn("brinelock_oauth_state", res2.headers.get("set-cookie", ""))
        finally:
            os.environ.pop("GOOGLE_CLIENT_ID", None)
            os.environ.pop("GOOGLE_CLIENT_SECRET", None)

    def test_auth_store_register_or_login_oauth(self):
        from brinelock.web.auth import AuthStore
        store = AuthStore(db_path=os.path.join(self.temp_dir, "oauth_test.db"))
        user = store.register_or_login_oauth("test_google_user@gmail.com", provider="google")
        self.assertEqual(user.email, "test_google_user@gmail.com")
        self.assertEqual(user.plan, "free")

        # Verify API key automatically minted
        keys = store.list_api_keys(user.id)
        self.assertEqual(len(keys), 1)
        self.assertTrue(keys[0]["key"].startswith("brinelock_live_"))
        self.assertEqual(keys[0]["label"], "Google Primary Key")

        # Calling again returns same user
        user2 = store.register_or_login_oauth("test_google_user@gmail.com", provider="google")
        self.assertEqual(user.id, user2.id)

    def test_held_actions_endpoints(self):
        # Register an R2 tool
        from brinelock.core.taxonomy import ActionClass
        self.session.active_token = self.session.authority.mint_root_token(
            subject=self.session.subject,
            allowed_tools=self.session.active_token.allowed_tools + ["send_notification"],
        )
        self.session.gateway.register_tool(
            "send_notification",
            lambda **kw: "Sent",
            action_class=ActionClass.R2_DELAYABLE_HOLD,
            undo_window_seconds=30.0,
        )
        # Execute with hold_r2=True
        exec_res = self.session.run("send_notification", hold_r2=True, message="Test notice")
        self.assertIsNotNone(exec_res.hold_item)
        hold_id = exec_res.hold_item.hold_id

        # Unauthenticated /api/held and /api/cancel-held MUST fail closed with 401
        self.assertEqual(self.client.get("/api/held").status_code, 401)
        self.assertEqual(self.client.post(f"/api/cancel-held/{hold_id}").status_code, 401)

        # Authenticated tenant can list held actions cleanly
        reg = self.client.post(
            "/api/auth/register",
            json={"email": f"held_{uuid.uuid4().hex[:8]}@example.com", "password": "StrongPass123!"},
        )
        self.assertEqual(reg.status_code, 200)
        tok = reg.json()["session_token"]
        res = self.client.get("/api/held", headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("held_count", res.json())

    def test_privacy_page(self):
        res = self.client.get("/privacy")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Privacy Policy", res.text)
        self.assertIn("Google API Services User Data Policy", res.text)
        self.assertIn("Limited Use", res.text)

        # Test alias route
        res_alias = self.client.get("/privacy-policy")
        self.assertEqual(res_alias.status_code, 200)

    def test_terms_page(self):
        res = self.client.get("/terms")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Terms of Service", res.text)
        self.assertIn("BrineLock", res.text)

        # Test alias route
        res_alias = self.client.get("/terms-of-service")
        self.assertEqual(res_alias.status_code, 200)

    def test_logo_and_favicon_endpoints(self):
        res = self.client.get("/logo.png")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("content-type"), "image/png")

        res_fav = self.client.get("/favicon.ico")
        self.assertEqual(res_fav.status_code, 200)

        res_avatar = self.client.get("/tanmay-avatar.jpg")
        self.assertEqual(res_avatar.status_code, 200)
        self.assertEqual(res_avatar.headers.get("content-type"), "image/jpeg")

    def test_creator_attribution_and_private_repo_cleanup(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.text
        self.assertIn("https://www.linkedin.com/in/tanmay-jain-dev/", html)
        self.assertIn("/tanmay-avatar.jpg", html)
        self.assertIn("Built by <strong>Tanmay Jain</strong>", html)
        self.assertIn("Engineered &amp; maintained by", html)
        self.assertNotIn("live-user-count", html)
        self.assertNotIn("GitHub Repository", html)
        self.assertNotIn("https://github.com/TanmayJain-dev/BrineLock", html)

    def test_google_site_verification(self):
        # Exact verification file must succeed
        res = self.client.get("/googled0e25ff445c25d9a.html")
        self.assertEqual(res.status_code, 200)
        self.assertIn("google-site-verification: googled0e25ff445c25d9a.html", res.text)

        # Bogus files must return 404 to satisfy Google's anti-spoofing check
        res_fake = self.client.get("/google1234567890abcdef.html")
        self.assertEqual(res_fake.status_code, 404)

    def test_unreachable_postgres_graceful_degradation(self):
        from unittest.mock import patch
        import psycopg2
        from fastapi.testclient import TestClient
        from brinelock.web.app import create_app

        old_db_url = os.environ.get("DATABASE_URL")
        os.environ["DATABASE_URL"] = "postgresql://user:pass@127.0.0.1:1/unreachable_db"
        try:
            with patch("brinelock.web.auth.psycopg2.connect", side_effect=psycopg2.OperationalError("SSL connection closed")):
                degraded_app = create_app(session=self.session)
                degraded_client = TestClient(degraded_app)

                self.assertEqual(degraded_client.get("/").status_code, 200)
                self.assertEqual(degraded_client.get("/favicon.ico").status_code, 200)

                health = degraded_client.get("/v1/health")
                self.assertEqual(health.status_code, 200)
                self.assertEqual(health.json()["database"], "unreachable")

                stats = degraded_client.get("/api/stats/public")
                self.assertEqual(stats.status_code, 200)
                self.assertTrue(stats.json().get("db_unavailable"))

                me = degraded_client.get("/api/auth/me")
                self.assertEqual(me.status_code, 200)
                self.assertFalse(me.json()["authenticated"])

                login_res = degraded_client.post("/api/auth/login", json={"email": "a@b.com", "password": "password123"})
                self.assertEqual(login_res.status_code, 503)
        finally:
            if old_db_url is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = old_db_url


if __name__ == "__main__":
    unittest.main()

