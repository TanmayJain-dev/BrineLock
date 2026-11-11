"""
Unit Tests for Sentinel Commercial Web Platform Endpoints
"""

import unittest
import tempfile
import shutil

try:
    import fastapi
    from fastapi.testclient import TestClient
    from agent_sentinel.web.app import create_app
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False
    TestClient = None
    create_app = None

from agent_sentinel.vibe import VibeSession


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
        self.assertIn("Agent-Sentinel", response.text)
        self.assertIn("Safety Switch", response.text)

    def test_get_dashboard_page(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Agent-Sentinel Console", response.text)
        self.assertIn("Class C Approvals", response.text)

    def test_get_status_api(self):
        self.session.run("write_file", path="demo.txt", content="sample")
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("session", data)
        self.assertEqual(data["session"]["subject"], "test_dashboard_agent")
        self.assertEqual(len(data["entries"]), 1)

    def test_undo_api_endpoint(self):
        self.session.run("write_file", path="temp.txt", content="before undo")
        res = self.client.post("/api/undo")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "rolled_back")
        self.assertEqual(data["rolled_back_count"], 1)

    def test_generate_api_keys(self):
        res = self.client.post("/api/keys/generate")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["key"].startswith("sentinel_live_"))

    def test_checkout_session(self):
        res = self.client.post("/api/checkout/session", json={"plan": "pro_19_mo"})
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "checkout_initialized")
        self.assertIn("cs_test_", data["session_id"])

    def test_simulate_attack_scenario(self):
        res = self.client.post("/api/simulate/injection")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["scenario"], "injection")
        self.assertEqual(data["intercepted_by"], "SentinelGateway")

    def test_mcp_config_endpoint(self):
        res = self.client.get("/api/mcp/config")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("mcpServers", data)
        self.assertIn("sentinel", data["mcpServers"])

    def test_held_actions_endpoints(self):
        # Register an R2 tool
        from agent_sentinel.core.taxonomy import ActionClass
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

        # Verify /api/held
        res = self.client.get("/api/held")
        self.assertEqual(res.status_code, 200)
        held_data = res.json()
        self.assertEqual(held_data["held_count"], 1)
        self.assertEqual(held_data["held"][0]["hold_id"], hold_id)

        # Verify /api/cancel-held/{hold_id}
        cancel_res = self.client.post(f"/api/cancel-held/{hold_id}")
        self.assertEqual(cancel_res.status_code, 200)
        self.assertEqual(cancel_res.json()["status"], "canceled")


if __name__ == "__main__":
    unittest.main()
