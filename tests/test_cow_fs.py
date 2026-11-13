"""
Unit Tests for User-Space Copy-on-Write (CoW) Filesystem
"""

import unittest
import tempfile
import os
import shutil
from brinelock.shadow.cow_fs import CowFilesystem


class TestCowFilesystem(unittest.TestCase):

    def setUp(self):
        self.lower_dir = tempfile.mkdtemp(prefix="sentinel_lower_")
        self.upper_dir = tempfile.mkdtemp(prefix="sentinel_upper_")

        # Create base file in lowerdir
        with open(os.path.join(self.lower_dir, "base.txt"), "w") as f:
            f.write("Line 1: production original\nLine 2: stable data\n")

        self.cow = CowFilesystem(lower_dir=self.lower_dir, upper_dir=self.upper_dir)

    def tearDown(self):
        shutil.rmtree(self.lower_dir, ignore_errors=True)
        shutil.rmtree(self.upper_dir, ignore_errors=True)

    def test_read_falls_through_to_lower(self):
        content = self.cow.read_file("base.txt")
        self.assertIn("Line 1: production original", content)

    def test_write_isolated_in_upper_generates_diff(self):
        self.cow.write_file("base.txt", "Line 1: production original\nLine 2: modified in shadow!\n")

        # Upper has changed, but lower is UNTOUCHED
        with open(os.path.join(self.lower_dir, "base.txt"), "r") as f:
            real_content = f.read()
        self.assertIn("Line 2: stable data", real_content)

        diff = self.cow.generate_diff()
        self.assertTrue(diff.has_changes)
        self.assertEqual(diff.files_modified, 1)
        self.assertIn("+Line 2: modified in shadow!", diff.deltas[0].unified_diff)

    def test_commit_merges_upper_into_lower(self):
        self.cow.write_file("new_feature.py", "def run(): pass\n")
        self.cow.commit()

        # After commit, file exists in lowerdir
        self.assertTrue(os.path.exists(os.path.join(self.lower_dir, "new_feature.py")))

    def test_reset_discards_shadow_mutations(self):
        self.cow.write_file("malicious.sh", "rm -rf /")
        self.cow.reset()

        diff = self.cow.generate_diff()
        self.assertFalse(diff.has_changes)
        self.assertFalse(os.path.exists(os.path.join(self.lower_dir, "malicious.sh")))

    def test_path_traversal_prevention(self):
        with self.assertRaises(PermissionError):
            self.cow.read_file("../../etc/passwd")

        with self.assertRaises(PermissionError):
            self.cow.write_file("../outside.txt", "evil")

        with self.assertRaises(PermissionError):
            self.cow.delete_file("../outside.txt")


if __name__ == "__main__":
    unittest.main()
