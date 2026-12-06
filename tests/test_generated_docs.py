"""Generated files must match their sources."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class GeneratedFilesTest(unittest.TestCase):
    def check(self, script):
        result = subprocess.run([sys.executable, script, "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_skill_references_match_their_notes(self):
        self.check("tools/sync_skill_references.py")

    def test_standards_coverage_page_is_current_and_ids_are_valid(self):
        self.check("tools/standards_coverage.py")


if __name__ == "__main__":
    unittest.main()
