"""Documented install commands must run this released version, never a branch."""
import re
import unittest
from pathlib import Path

from open_security_agent import __version__

ROOT = Path(__file__).resolve().parents[1]
FILES = ("README.md", "docs/clients.md", "docs/publish-pypi.md", "open_security_agent/installer.py")


class InstallPinTest(unittest.TestCase):
    def test_every_uvx_and_pip_command_names_this_version(self):
        for rel in FILES:
            text = (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(file=rel):
                for command in re.findall(r"uvx [^`\n|]*", text):
                    self.assertIn(f"open-security-agent@{__version__}", command, command)
                for version in re.findall(r"pip install open-security-agent==([0-9.]+)", text):
                    self.assertEqual(version, __version__)
                self.assertNotRegex(text, r"git\+https://github\.com/iannini25/open-security-agent")
                for tag in re.findall(r"git clone --branch (\S+)", text):
                    self.assertEqual(tag, f"v{__version__}")

    def test_changelog_has_this_version(self):
        self.assertIn(f"## {__version__} ", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
