"""
Unit Tests for Vibe Coder Zero-Config API & Instant Rollback
"""

import unittest
import tempfile
import os
import shutil
from agent_sentinel.vibe import guard, protect, undo, VibeSession
from agent_sentinel.core.secret_shield import SecretShieldViolationError


class TestVibeApi(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_guard_context_manager_and_undo(self):
        with guard(workspace=self.temp_dir) as g:
            # 1. Agent creates a new file
            res1 = g.run("write_file", path="main.py", content="print('hello v1')\n")
            self.assertTrue(res1.success)

            file_path = os.path.join(self.temp_dir, "main.py")
            self.assertTrue(os.path.exists(file_path))

            # 2. Agent overwrites it with buggy code
            res2 = g.run("write_file", path="main.py", content="syntax_error_crash(\n")
            self.assertTrue(res2.success)

            with open(file_path, "r") as f:
                self.assertEqual(f.read(), "syntax_error_crash(\n")

            # 3. Vibe coder hits 1-click undo!
            rolled = g.undo(steps=1)
            self.assertEqual(len(rolled), 1)

            # File is restored to hello v1!
            with open(file_path, "r") as f:
                self.assertEqual(f.read(), "print('hello v1')\n")

    def test_guard_blocks_secret_shield_violations(self):
        with guard(workspace=self.temp_dir) as g:
            with self.assertRaises(SecretShieldViolationError):
                g.run("write_file", path=".env", content="STRIPE_KEY=live_123")


if __name__ == "__main__":
    unittest.main()
