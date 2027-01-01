"""
Unit Tests for User Authentication, API Key Store, and Remote Gateway API (/v1/tools/execute)
"""

import unittest
import tempfile
import os
import shutil
from fastapi.testclient import TestClient

from brinelock.web.auth import AuthStore
from brinelock.web.app import create_app
from brinelock.client import RemoteSentinelClient, RemoteBrineLockClient


class TestRemoteApiAndAuth(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.auth_db = os.path.join(self.temp_dir, "test_auth.db")
        self._prev_env = os.environ.get("BRINELOCK_AUTH_DB") or os.environ.get("SENTINEL_AUTH_DB")
        os.environ["BRINELOCK_AUTH_DB"] = self.auth_db
        self.store = AuthStore(db_path=self.auth_db)
        self.app = create_app()
        self.client = TestClient(self.app)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)
        if self._prev_env is not None:
            os.environ["BRINELOCK_AUTH_DB"] = self._prev_env
        else:
            os.environ.pop("BRINELOCK_AUTH_DB", None)

    def test_user_registration_and_login_flow(self):
        reg_res = self.client.post("/api/auth/register", json={
            "email": "tanmay@test.dev",
            "password": "supersecretpassword",
        })
        self.assertEqual(reg_res.status_code, 200)
        data = reg_res.json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["user"]["email"], "tanmay@test.dev")
        self.assertTrue(data["api_key"].startswith("brinelock_live_") or data["api_key"].startswith("sentinel_live_"))

        dup_res = self.client.post(
            "/api/auth/register",
            headers={"Origin": "http://testserver"},
            json={
                "email": "tanmay@test.dev",
                "password": "password123",
            },
        )
        self.assertEqual(dup_res.status_code, 400)

        login_res = self.client.post(
            "/api/auth/login",
            headers={"Origin": "http://testserver"},
            json={
                "email": "tanmay@test.dev",
                "password": "supersecretpassword",
            },
        )
        self.assertEqual(login_res.status_code, 200)

        bad_login = self.client.post(
            "/api/auth/login",
            headers={"Origin": "http://testserver"},
            json={
                "email": "tanmay@test.dev",
                "password": "wrongpassword",
            },
        )
        self.assertEqual(bad_login.status_code, 401)

    def test_remote_tool_execution_api_with_api_key(self):
        user = self.store.register_user("dev@agency.com", "password123")
        keys = self.store.list_api_keys(user.id)
        api_key = keys[0]["key"]

        res = self.client.post(
            "/v1/tools/execute",
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "tool_name": "write_file",
                "arguments": {"path": "remote_app.py", "content": "print('Deployed online')"},
                "session_id": "cursor_session_1",
            },
        )
        self.assertEqual(res.status_code, 200)
        resp_data = res.json()
        self.assertEqual(resp_data["status"], "success")
        self.assertEqual(resp_data["tool_name"], "write_file")
        self.assertIn("diff_summary", resp_data)

    def test_remote_tool_execution_unauthorized_without_key(self):
        res = self.client.post(
            "/v1/tools/execute",
            json={"tool_name": "write_file", "arguments": {}},
        )
        self.assertEqual(res.status_code, 401)

    def test_remote_undo_action(self):
        user = self.store.register_user("undo_dev@test.dev", "password123")
        keys = self.store.list_api_keys(user.id)
        api_key = keys[0]["key"]

        self.client.post(
            "/v1/tools/execute",
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "tool_name": "write_file",
                "arguments": {"path": "temp_delete.txt", "content": "temporary"},
            },
        )

        undo_res = self.client.post(
            "/v1/actions/undo",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"steps": 1},
        )
        self.assertEqual(undo_res.status_code, 200)
        self.assertEqual(undo_res.json()["status"], "rolled_back")


if __name__ == "__main__":
    unittest.main()
