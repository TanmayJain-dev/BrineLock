"""Tests for NeonBranchGuard (ephemeral Neon branches + SQLite shadow) and ComplianceBundleExporter."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from brinelock.ledger.compliance_bundle import ComplianceBundleExporter
from brinelock.shadow.neon_branch_guard import DestructiveSqlBlockedError, NeonBranchGuard


class TestNeonBranchGuard(unittest.TestCase):
    def _make_sqlite_db(self, path: Path) -> None:
        conn = sqlite3.connect(str(path))
        conn.execute("CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, active INTEGER)")
        conn.executemany(
            "INSERT INTO customers (name, active) VALUES (?, ?)",
            [(f"cust_{i}", 1 if i < 5 else 0) for i in range(10)],
        )
        conn.commit()
        conn.close()

    def test_01_blocks_drop_table_and_unscoped_delete(self):
        guard = NeonBranchGuard()
        risk1, _ = guard.analyze_sql("DROP TABLE customers;")
        self.assertEqual(risk1, "DESTRUCTIVE")
        risk2, _ = guard.analyze_sql("DELETE FROM customers;")
        self.assertEqual(risk2, "DESTRUCTIVE")
        risk3, _ = guard.analyze_sql("DELETE FROM customers WHERE 1=1;")
        self.assertEqual(risk3, "DESTRUCTIVE")

    def test_02_flags_overprivileged_service_role_uri(self):
        guard = NeonBranchGuard()
        _, warnings = guard.analyze_sql(
            "SELECT * FROM tickets;",
            connection_uri="postgresql://service_role:secret@db.supabase.co:5432/postgres",
        )
        self.assertTrue(any("Over-privileged" in w for w in warnings))

    def test_03_sqlite_shadow_computes_exact_diff_without_touching_real_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "prod.db"
            self._make_sqlite_db(db)

            guard = NeonBranchGuard(max_affected_rows=10)
            diff = guard.dry_run_on_sqlite(db, "DELETE FROM customers WHERE active = 0;")
            self.assertEqual(diff.backend, "sqlite_shadow")
            self.assertEqual(diff.tables_before["customers"], 10)
            self.assertEqual(diff.tables_after["customers"], 5)
            self.assertEqual(diff.rows_delta["customers"], -5)
            self.assertEqual(diff.total_rows_affected, 5)

            # Real DB MUST remain completely untouched (still 10 rows!)
            conn = sqlite3.connect(str(db))
            count = conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
            conn.close()
            self.assertEqual(count, 10)

    def test_04_sqlite_shadow_blocks_when_affected_rows_exceed_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "prod.db"
            self._make_sqlite_db(db)
            guard = NeonBranchGuard(max_affected_rows=3)
            with self.assertRaises(DestructiveSqlBlockedError):
                guard.dry_run_on_sqlite(db, "DELETE FROM customers WHERE active = 0;")

    def test_05_neon_branch_lifecycle_always_deletes_ephemeral_branch_even_on_error(self):
        api_calls = []

        def fake_http(method, url, headers, payload):
            api_calls.append((method, url))
            if method == "POST":
                return {
                    "branch": {"id": "br-shadow-999"},
                    "connection_uris": [{"connection_uri": "postgresql://ephemeral@neon.tech/neondb"}],
                }
            return {"deleted": True}

        guard = NeonBranchGuard(
            api_key="neon_test_key",
            project_id="proj-123",
            max_affected_rows=5,
            http_client=fake_http,
        )
        # Executor reports 50 rows affected -> exceeds cap -> raises, but DELETE MUST still run!
        with self.assertRaises(DestructiveSqlBlockedError):
            guard.dry_run_on_neon(
                "DELETE FROM orders WHERE status = 'old';",
                executor=lambda uri, sql: {"orders": -50},
            )

        self.assertEqual(len(api_calls), 2)
        self.assertEqual(api_calls[0][0], "POST")
        self.assertEqual(api_calls[1][0], "DELETE")
        self.assertTrue(api_calls[1][1].endswith("/branches/br-shadow-999"))


class TestComplianceBundleExporter(unittest.TestCase):
    def test_06_exports_and_verifies_signed_bundle_and_catches_1byte_tamper(self):
        key = b"compliance-hmac-key-32bytes-long!"
        exp = ComplianceBundleExporter(signing_key=key, organization="acme-corp")
        exp.record("s1", "read_file", "ALLOW", "OK", arguments={"path": "README.md"})
        exp.record("s1", "http_post", "BLOCK", "SSRF_BLOCKED", reason="169.254.169.254 blocked", arguments={"url": "http://169.254.169.254"})

        bundle = exp.export_bundle(policy_snapshot={"max_usd": 10.0})
        ok, errs = ComplianceBundleExporter.verify_bundle(bundle, signing_key=key)
        self.assertTrue(ok, f"Expected valid bundle, got errors: {errs}")
        self.assertEqual(bundle["envelope"]["summary"]["blocked"], 1)

        # Tamper 1 field in an entry -> MUST fail both chain & HMAC checks
        bundle["envelope"]["entries"][1]["entry"]["verdict"] = "ALLOW"
        ok2, errs2 = ComplianceBundleExporter.verify_bundle(bundle, signing_key=key)
        self.assertFalse(ok2)
        self.assertGreaterEqual(len(errs2), 2)

    def test_07_exports_valid_sarif_2_1_0_for_blocked_events(self):
        exp = ComplianceBundleExporter()
        exp.record("s1", "read_file", "ALLOW", "OK")
        exp.record("s1", "send_email", "BLOCK", "CANARY_LEAK", reason="Canary exfiltration halted")
        sarif = exp.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CANARY_LEAK")


if __name__ == "__main__":
    unittest.main()
