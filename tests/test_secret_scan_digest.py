import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from open_security_agent import secret_scan

LINUX_X64 = "8b6fd684fcd5b4ebe39b68abb072ce59e1063ce7ed4abd556157697845f1f088"


def write_fake_binary(root, marker):
    """Write a runnable script that records its own execution in the marker file."""
    if os.name == "nt":
        fake = root / "gitleaks.cmd"
        fake.write_text(f'@echo ran> "{marker}"\r\n@echo 0.0.0\r\n')
    else:
        fake = root / "gitleaks"
        fake.write_text(f'#!/bin/sh\necho ran > "{marker}"\necho 0.0.0\n')
        fake.chmod(0o755)
    return fake


class SecretScanDigestTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.scope = self.root / "scope"
        self.scope.mkdir()
        (self.scope / "settings.txt").write_text("feature_enabled = false\n")
        self.marker = self.root / "executed.marker"

    def scan(self, binary, **options):
        return secret_scan.scan(binary, self.scope, "settings.txt", **options)

    def test_unknown_executable_is_refused_and_never_executed(self):
        fake = write_fake_binary(self.root, self.marker)
        with self.assertRaisesRegex(ValueError, "Install the official Gitleaks 8.30.0 release"):
            self.scan(fake)
        self.assertFalse(self.marker.exists())

    def test_unverified_executable_runs_only_when_explicitly_allowed(self):
        fake = write_fake_binary(self.root, self.marker)
        with self.assertRaisesRegex(ValueError, "Use Gitleaks 8.30.0 for reproducible output"):
            self.scan(fake, allow_unverified_binary=True)
        self.assertTrue(self.marker.exists())

    def test_directory_is_refused(self):
        with self.assertRaisesRegex(ValueError, "regular file"):
            self.scan(self.root)

    def test_missing_path_is_refused(self):
        with self.assertRaisesRegex(ValueError, "regular file"):
            self.scan(self.root / "absent")

    def test_oversized_executable_is_refused_and_never_executed(self):
        fake = write_fake_binary(self.root, self.marker)
        with mock.patch.object(secret_scan, "MAX_BINARY", fake.stat().st_size - 1):
            with self.assertRaisesRegex(ValueError, "at most 64 MiB"):
                self.scan(fake, allow_unverified_binary=True)
        self.assertFalse(self.marker.exists())

    def test_digest_table_holds_official_release_executables(self):
        table = secret_scan.GITLEAKS_EXECUTABLE_SHA256
        for digest, build in table.items():
            self.assertRegex(digest, r"\A[0-9a-f]{64}\Z")
            self.assertRegex(build, r"\A(linux|darwin|windows)_[a-z0-9]+\Z")
        self.assertEqual(table[LINUX_X64], "linux_x64")
        self.assertNotIn(secret_scan.UNVERIFIED_BUILD, table.values())
        self.assertEqual(len(set(table.values())), len(table))


if __name__ == "__main__":
    unittest.main()
