"""
Unit Tests for Filesystem Shadow Sandbox & State Diffs
"""

import unittest
import tempfile
import os
import shutil
from agent_sentinel.shadow.fs_shadow import FilesystemShadow


class TestFilesystemShadow(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.shadow = FilesystemShadow(workspace_root=self.temp_dir)
        self.test_file = os.path.join(self.temp_dir, "config.json")
        with open(self.test_file, "w") as f:
            f.write('{\n  "version": "1.0",\n  "status": "active"\n}\n')

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_preview_modify_file(self):
        new_content = '{\n  "version": "2.0",\n  "status": "active"\n}\n'
        diff = self.shadow.preview_write("config.json", new_content)

        self.assertEqual(diff.operation, "MODIFY")
        self.assertIn("-  \"version\": \"1.0\"", diff.unified_diff)
        self.assertIn("+  \"version\": \"2.0\"", diff.unified_diff)
        self.assertEqual(diff.inverse_action["type"], "WRITE_FILE")
        self.assertIn('"version": "1.0"', diff.inverse_action["content"])

        # Verify real file was UNCHANGED
        with open(self.test_file, "r") as f:
            current_content = f.read()
        self.assertIn('"version": "1.0"', current_content)

    def test_preview_create_new_file(self):
        diff = self.shadow.preview_write("new_script.py", "print('hello world')\n")

        self.assertEqual(diff.operation, "CREATE")
        self.assertEqual(diff.lines_added, 1)
        self.assertIn("+print('hello world')", diff.unified_diff)
        self.assertEqual(diff.inverse_action["type"], "DELETE_FILE")

        # Verify file does not exist on disk
        self.assertFalse(os.path.exists(os.path.join(self.temp_dir, "new_script.py")))

    def test_preview_delete_file(self):
        diff = self.shadow.preview_delete("config.json")

        self.assertEqual(diff.operation, "DELETE")
        self.assertGreater(diff.lines_removed, 0)
        self.assertEqual(diff.inverse_action["type"], "RESTORE_FILE")

        # Verify file still exists on disk
        self.assertTrue(os.path.exists(self.test_file))


if __name__ == "__main__":
    unittest.main()
