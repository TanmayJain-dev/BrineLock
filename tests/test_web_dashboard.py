"""
Unit Tests for Sentinel Web Dashboard API Endpoints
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
class TestWebDashboard(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.session = VibeSession(workspace=self.temp_dir, subject="test_dashboard_agent")
        self.app = create_app(session=self.session)
        self.client = TestClient(self.app)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_get_dashboard_index(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Agent-Sentinel", response.text)
        self.assertIn("Vibe Console", response.text)

    def test_get_status_api(self):
        # Commit an action in session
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


if __name__ == "__main__":
    unittest.main()
