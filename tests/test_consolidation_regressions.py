"""Regression tests for BrineLock v1.7.0 consolidation fixes."""
from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

import brinelock
from brinelock.web.app import create_app


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestConsolidationRegressions(unittest.TestCase):
    def test_01_pyproject_version_and_cinema_package_data_synced(self):
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{brinelock.__version__}"', pyproject)
        self.assertIn('"static/assets/cinema/*"', pyproject)

    def test_02_terms_has_no_literal_markdown_backticks(self):
        terms = (REPO_ROOT / "brinelock/web/templates/terms.html").read_text(encoding="utf-8")
        self.assertNotIn("(`brinelock_live_...`)", terms)
        self.assertIn(">brinelock_live_...</code>", terms)

    def test_03_privacy_and_terms_use_unified_midnight_lime_obsidian(self):
        for name in ("privacy.html", "terms.html"):
            src = (REPO_ROOT / "brinelock/web/templates" / name).read_text(encoding="utf-8")
            self.assertNotIn("#05070d", src.lower(), f"Legacy color #05070d still present in {name}")
            self.assertIn("color-scheme: dark;", src)

    def test_04_dashboard_wires_sse_visibility_polling_and_modal_focus_trap(self):
        dash = (REPO_ROOT / "brinelock/web/templates/dashboard.html").read_text(encoding="utf-8")
        self.assertIn("color-scheme: dark;", dash)
        self.assertIn("visibilitychange", dash)
        self.assertIn("if (!document.hidden) fetchStatus()", dash)
        self.assertIn("initAccessibleModals", dash)
        self.assertIn("previousFocus.focus()", dash)
        self.assertGreaterEqual(dash.count("connectLiveEventStream("), 2)

    def test_05_dashboard_probe_formats_milliseconds_and_advances_quickstart(self):
        dash = (REPO_ROOT / "brinelock/web/templates/dashboard.html").read_text(encoding="utf-8")
        self.assertIn("rawUs >= 1000 ? `${(rawUs / 1000).toFixed(2)}ms`", dash)
        self.assertIn("markQuickstartStep(2)", dash)

    def test_06_app_publishes_sse_events_on_pcre_verify(self):
        app_src = (REPO_ROOT / "brinelock/web/app.py").read_text(encoding="utf-8")
        self.assertIn("sse_broker.publish(", app_src)

    def test_07_stream_endpoints_enforce_auth_and_report_v17_capabilities(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["BRINELOCK_AUTH_DB"] = str(Path(tmp) / "auth.db")
            try:
                client = TestClient(create_app())
                unauth = client.get("/api/stream/events")
                self.assertEqual(unauth.status_code, 401)

                caps = client.get("/api/v1.7/capabilities")
                self.assertEqual(caps.status_code, 200)
                body = caps.json()
                self.assertEqual(body["version"], "1.7.0")
                self.assertIn("mcp_manifest_pinning", body["shields"])
            finally:
                os.environ.pop("BRINELOCK_AUTH_DB", None)

    def test_08_docs_and_landing_do_not_report_stale_98_test_count(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("98 unit tests", readme)
        landing = (REPO_ROOT / "brinelock/web/templates/landing.html").read_text(encoding="utf-8")
        self.assertIn('data-count-to="364"', landing)



    def test_09_tenant_mutation_and_approval_routes_reject_anonymous_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["BRINELOCK_AUTH_DB"] = str(Path(tmp) / "auth.db")
            try:
                client = TestClient(create_app())
                checks = [
                    ("GET", "/api/policies", None),
                    ("POST", "/api/policies/switch", {"profile_id": "default"}),
                    ("POST", "/api/policies/create", {"profile_id": "test", "name": "Test", "profile_type": "personal"}),
                    ("DELETE", "/api/policies/test", None),
                    ("POST", "/api/policies/update-rule", {"tool_name": "test", "mode": "BLOCK"}),
                    ("DELETE", "/api/policies/rule/test", None),
                    ("POST", "/api/approve/missing", None),
                    ("POST", "/api/reject/missing", None),
                    ("POST", "/api/undo", None),
                    ("GET", "/api/held", None),
                    ("POST", "/api/cancel-held/missing", None),
                    ("GET", "/v1/agent/manifest", None),
                ]
                for method, path, body in checks:
                    response = client.request(method, path, json=body) if body is not None else client.request(method, path)
                    self.assertEqual(response.status_code, 401, f"{method} {path}: {response.status_code}")
            finally:
                os.environ.pop("BRINELOCK_AUTH_DB", None)

    def test_10_telegram_webhook_fails_closed_without_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["BRINELOCK_AUTH_DB"] = str(Path(tmp) / "auth.db")
            prev = os.environ.pop("TELEGRAM_WEBHOOK_SECRET", None)
            try:
                client = TestClient(create_app())
                self.assertEqual(client.post("/api/webhooks/telegram", json={}).status_code, 503)
            finally:
                os.environ.pop("BRINELOCK_AUTH_DB", None)
                if prev is not None:
                    os.environ["TELEGRAM_WEBHOOK_SECRET"] = prev

    def test_11_whatsapp_webhook_fails_closed_without_secret_and_rejects_bad_hmac(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["BRINELOCK_AUTH_DB"] = str(Path(tmp) / "auth.db")
            prev = os.environ.pop("WHATSAPP_APP_SECRET", None)
            try:
                client = TestClient(create_app())
                # Unconfigured secret -> 503 fail closed
                self.assertEqual(client.post("/api/webhooks/whatsapp", json={}).status_code, 503)
                # Configured secret + invalid signature -> 403
                os.environ["WHATSAPP_APP_SECRET"] = "wa-test-secret"
                self.assertEqual(
                    client.post(
                        "/api/webhooks/whatsapp",
                        json={},
                        headers={"X-Hub-Signature-256": "sha256=deadbeef"},
                    ).status_code,
                    403,
                )
            finally:
                os.environ.pop("BRINELOCK_AUTH_DB", None)
                if prev is None:
                    os.environ.pop("WHATSAPP_APP_SECRET", None)
                else:
                    os.environ["WHATSAPP_APP_SECRET"] = prev


if __name__ == "__main__":
    unittest.main()
