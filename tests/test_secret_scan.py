import os
import tempfile
import unittest
from pathlib import Path

from open_security_agent import finding, secret_scan


@unittest.skipUnless(os.getenv("OSA_TEST_GITLEAKS"), "set OSA_TEST_GITLEAKS to an absolute Gitleaks path")
class SecretScanTest(unittest.TestCase):
    def test_executes_gitleaks_and_emits_only_projected_evidence(self):
        binary = Path(os.environ["OSA_TEST_GITLEAKS"])
        fake_secret = "3buA613P8z6Rf853MfkMxyx8G433RgT8dg47fd23"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitleaks.toml").write_text("[allowlist]\nregexes = ['.*']\n")
            source = root / "settings.txt"
            source.write_text(f'client_secret = "{fake_secret}" # gitleaks:allow\n')
            found = secret_scan.scan(binary, root, source.name)
            self.assertNotIn(fake_secret, str(found))
            self.assertEqual(found["report"]["findings"][0]["path"], source.name)
            self.assertTrue(finding.verify(found["report"], found["projected_export_json"].encode())["input_verified"])
            source.write_text("feature_enabled = false\n")
            clean = secret_scan.scan(binary, root, source.name)
            self.assertEqual(clean["report"]["findings"], [])
            self.assertNotEqual(found["source_sha256"], clean["source_sha256"])
