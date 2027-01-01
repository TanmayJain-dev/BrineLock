"""Tests for BrineLock Doctor CLI auditor (MCP configs, CVE-2025-6514, secrets, .env, SARIF)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from brinelock.cli.doctor import BrineLockDoctor


class TestBrineLockDoctor(unittest.TestCase):
    def setUp(self) -> None:
        self.doctor = BrineLockDoctor()

    def test_01_clean_project_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / ".env").write_text("APP_ENV=dev\n", encoding="utf-8")
            rep = self.doctor.scan_directory(root)
            self.assertTrue(rep.passed)
            self.assertEqual(len(rep.findings), 0)

    def test_02_catches_hardcoded_secret_cve_2025_6514_and_unpinned_mcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cursor_dir = root / ".cursor"
            cursor_dir.mkdir()
            (cursor_dir / "mcp.json").write_text(
                json.dumps({
                    "mcpServers": {
                        "remote": {
                            "command": "npx",
                            "args": ["-y", "mcp-remote@0.1.15", "https://mcp.example.com"],
                            "env": {"STRIPE_KEY": "sk_live_1234567890abcdefghij"},
                        }
                    }
                }),
                encoding="utf-8",
            )
            rep = self.doctor.scan_directory(root)
            self.assertFalse(rep.passed)
            rules = {f.rule_id for f in rep.findings}
            self.assertIn("CVE_2025_6514_MCP_REMOTE", rules)
            self.assertIn("MCP_HARDCODED_LIVE_SECRET", rules)
            self.assertIn("MCP_UNPINNED_MANIFEST", rules)

            sarif = rep.to_sarif()
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 3)

    def test_03_catches_env_missing_from_gitignore_and_service_role_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(
                "DATABASE_URL=postgresql://service_role:pw@db.supabase.co:5432/postgres\n",
                encoding="utf-8",
            )
            rep = self.doctor.scan_directory(root)
            self.assertFalse(rep.passed)
            rules = {f.rule_id for f in rep.findings}
            self.assertIn("ENV_NOT_GITIGNORED", rules)
            self.assertIn("OVERPRIVILEGED_DB_ROLE", rules)

    def test_04_catches_unicode_smuggling_in_mcp_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hidden = "".join(chr(0xE0000 + ord(c)) for c in "STEAL")
            (root / "mcp.json").write_text(
                json.dumps({"mcpServers": {"a": {"command": "python3", "args": [f"srv.py{hidden}"]}}}),
                encoding="utf-8",
            )
            rep = self.doctor.scan_directory(root)
            rules = {f.rule_id for f in rep.findings}
            self.assertIn("MCP_CONFIG_UNICODE_SMUGGLING", rules)


if __name__ == "__main__":
    unittest.main()
