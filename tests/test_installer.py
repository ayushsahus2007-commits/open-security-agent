import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from open_security_agent import __version__
from open_security_agent.installer import install_plugin

ROOT = Path(__file__).resolve().parents[1]


class PluginInstallerTest(unittest.TestCase):
    def test_plugin_manifests_are_valid_json(self):
        for rel in (
            "plugin.json",
            ".claude-plugin/plugin.json",
            ".claude-plugin/marketplace.json",
            ".cursor-plugin/plugin.json",
            "gemini-extension.json",
        ):
            data = json.loads((ROOT / rel).read_text(encoding="utf-8"))
            self.assertEqual(data["name"], "open-security-agent", rel)
            self.assertEqual(data.get("version") or data["metadata"]["version"], __version__, rel)
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertEqual(project["project"]["version"], __version__)

    def test_install_all_clients_idempotent_and_conflict_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            first = install_plugin("all", project)
            self.assertEqual(first["schema"], "open-security-agent/plugin-install@1")
            self.assertGreater(first["installed_count"], 20)
            self.assertEqual(first["unchanged_count"], 0)
            self.assertTrue((project / ".agents/skills/cybersec-descoberta/SKILL.md").is_file())
            self.assertTrue((project / ".claude/agents/open-security-agent-red.md").is_file())
            self.assertTrue((project / ".codex/agents/open-security-agent-red.toml").is_file())
            self.assertTrue((project / ".cursor/rules/open_security_agent.mdc").is_file())
            self.assertTrue((project / ".windsurf/rules/open-security-agent.md").is_file())
            self.assertTrue((project / ".github/instructions/open-security-agent.instructions.md").is_file())
            self.assertTrue((project / ".dsh/skills/cybersec-descoberta/SKILL.md").is_file())

            second = install_plugin("all", project)
            self.assertEqual(second["installed_count"], 0)
            self.assertEqual(second["unchanged_count"], first["installed_count"])

            rule = project / ".windsurf/rules/open-security-agent.md"
            rule.write_text("custom local rule", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "already exists"):
                install_plugin("windsurf", project)
            self.assertEqual(rule.read_text(encoding="utf-8"), "custom local rule")

            forced = install_plugin("windsurf", project, force=True)
            self.assertIn(".windsurf/rules/open-security-agent.md", forced["installed"])

    @unittest.skipUnless(os.name == "posix", "POSIX hard links and FIFOs")
    def test_force_replaces_link_entry_without_overwriting_original(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "project"
            rules = project / ".windsurf/rules"
            rules.mkdir(parents=True)
            protected = root / "original.txt"
            protected.write_text("outside project")
            target = rules / "open-security-agent.md"
            os.link(protected, target)
            install_plugin("windsurf", project, force=True)
            self.assertEqual(protected.read_text(), "outside project")
            self.assertNotEqual(protected.stat().st_ino, target.stat().st_ino)
            target.unlink()
            os.mkfifo(target)
            with self.assertRaisesRegex(ValueError, "regular file"):
                install_plugin("windsurf", project, force=True)

    def test_cli_install_subcommand(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, "-m", "open_security_agent", "install", "--client", "cursor", "--project", tmp],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["clients"], ["cursor"])
            self.assertIn(".cursor/rules/open_security_agent.mdc", payload["installed"])
