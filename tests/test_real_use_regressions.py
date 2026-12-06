"""Regressions found by running the toolkit on real public repositories (docs/case-studies)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent import crypto_inventory
from open_security_agent.review import audit

ROOT = Path(__file__).resolve().parents[1]


class DirectoryInventoryTest(unittest.TestCase):
    def tree(self, temp, count):
        root = Path(temp)
        (root / "src").mkdir()
        for index in range(count):
            (root / f"a{index:03}.txt").write_text("nothing here\n")
        (root / "src/keys.py").write_text("key = rsa.generate_private_key(65537, 2048)\n")
        (root / "logo.bin").write_bytes(b"\x00\x01rsa")
        return root

    def test_default_limit_covers_a_repository_and_reports_completeness(self):
        self.assertGreaterEqual(crypto_inventory.MAX_SCAN_FILES, 5000)
        with tempfile.TemporaryDirectory() as temp:
            root = self.tree(temp, 300)
            report = crypto_inventory.inventory_directory(root)
            self.assertTrue(report["complete"])
            self.assertEqual(report["files_scanned"], 301)
            self.assertEqual([row["path"] for row in report["files"]], ["src/keys.py"])
            self.assertEqual(report["files_skipped"], {"binary": 1})
            cbom = crypto_inventory.to_cbom(report)
            self.assertIn({"name": "open-security-agent:complete", "value": "true"}, cbom["metadata"]["properties"])

    def test_truncated_scan_is_marked_incomplete_everywhere(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.tree(temp, 20)
            report = crypto_inventory.inventory_directory(root, max_files=5)
            self.assertFalse(report["complete"])
            self.assertEqual(report["files_skipped"]["limit-reached"], 16)
            cbom = crypto_inventory.to_cbom(report)
            self.assertIn({"name": "open-security-agent:complete", "value": "false"}, cbom["metadata"]["properties"])
            result = subprocess.run([sys.executable, "-m", "open_security_agent", "crypto-inventory",
                                     "--scope", str(root), "--max-files", "5"],
                                    cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(result.returncode, 0)
            self.assertFalse(json.loads(result.stdout)["complete"])
            self.assertIn("Incomplete inventory", result.stderr)

    def test_binary_input_is_named_as_binary(self):
        with self.assertRaisesRegex(ValueError, "binary"):
            crypto_inventory.inventory(b"\x00\x01\x02")


class ManifestInputTest(unittest.TestCase):
    def test_yaml_and_unsupported_kinds_explain_what_to_do(self):
        with self.assertRaisesRegex(ValueError, "YAML is not read directly"):
            audit(b"apiVersion: v1\nkind: Pod\n")
        service = json.dumps({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "web"}}).encode()
        with self.assertRaisesRegex(ValueError, "Supported: Pod, Deployment"):
            audit(service)


if __name__ == "__main__":
    unittest.main()
