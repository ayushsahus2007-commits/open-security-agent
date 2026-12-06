"""Documented install commands must run the tagged release of this version."""
import re
import unittest
from pathlib import Path

from open_security_agent import __version__

ROOT = Path(__file__).resolve().parents[1]
GIT = "git+https://github.com/iannini25/open-security-agent.git"


class InstallPinTest(unittest.TestCase):
    def test_no_documented_command_runs_the_default_branch(self):
        for rel in ("README.md", "docs/clients.md", "docs/publish-pypi.md", "open_security_agent/installer.py"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            for suffix in re.findall(re.escape(GIT) + r"(\S{0,12})", text):
                with self.subTest(file=rel):
                    self.assertTrue(suffix.startswith(f"@v{__version__}"), f"unpinned install command in {rel}")

    def test_changelog_has_this_version(self):
        self.assertIn(f"## {__version__} ", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
