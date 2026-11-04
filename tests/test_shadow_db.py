"""
Unit Tests for Database Shadow Sandbox (SQLite Savepoints & Diffs)
"""

import unittest
import tempfile
import os
import sqlite3
from agent_sentinel.shadow.db_shadow import DatabaseShadow


class TestDatabaseShadow(unittest.TestCase):

    def setUp(self):
        self.temp_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.temp_file.name
        self.temp_file.close()

        # Initialize test schema and seed data
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT, balance REAL)")
        cursor.execute("INSERT INTO users VALUES (1, 'Alice', 'admin', 1000.0)")
        cursor.execute("INSERT INTO users VALUES (2, 'Bob', 'user', 250.0)")
        conn.commit()
        conn.close()

        self.db_shadow = DatabaseShadow(self.db_path)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_preview_insert_row(self):
        diff = self.db_shadow.preview_mutation(
            table_name="users",
            operation="INSERT",
            query="INSERT INTO users VALUES (3, 'Charlie', 'user', 500.0)",
            pk_column="id",
        )

        self.assertEqual(diff.operation, "INSERT")
        self.assertEqual(diff.rows_affected, 1)
        self.assertEqual(len(diff.after_state), 3)
        self.assertIn("DELETE FROM users WHERE id = '3';", diff.inverse_sql)

        # Verify real database was NOT changed
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM users")
        count = cursor.fetchone()[0]
        conn.close()
        self.assertEqual(count, 2)

    def test_preview_update_row(self):
        diff = self.db_shadow.preview_mutation(
            table_name="users",
            operation="UPDATE",
            query="UPDATE users SET balance = 9999.0 WHERE id = 2",
            pk_column="id",
        )

        self.assertEqual(diff.operation, "UPDATE")
        self.assertEqual(diff.rows_affected, 1)
        self.assertTrue(any("UPDATE users SET" in sql and "250.0" in sql for sql in diff.inverse_sql))

        # Verify real database balance was NOT changed
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT balance FROM users WHERE id = 2")
        balance = cursor.fetchone()[0]
        conn.close()
        self.assertEqual(balance, 250.0)

    def test_preview_delete_row(self):
        diff = self.db_shadow.preview_mutation(
            table_name="users",
            operation="DELETE",
            query="DELETE FROM users WHERE id = 1",
            pk_column="id",
        )

        self.assertEqual(diff.operation, "DELETE")
        self.assertEqual(diff.rows_affected, 1)
        self.assertTrue(any("INSERT INTO users" in sql and "Alice" in sql for sql in diff.inverse_sql))

        # Verify real row was NOT deleted
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM users WHERE id = 1")
        name = cursor.fetchone()[0]
        conn.close()
        self.assertEqual(name, "Alice")


if __name__ == "__main__":
    unittest.main()
