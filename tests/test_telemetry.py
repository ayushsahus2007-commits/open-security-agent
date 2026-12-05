import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from open_security_agent.telemetry import MAX_LINES, summarize

ROOT = Path(__file__).resolve().parents[1]


class TelemetryTest(unittest.TestCase):
    def test_source_projection_and_hash(self):
        for source, expected_rule, expected_level, line in (
            ("wazuh", "900001", 5, 1), ("suricata", "1000001", 2, 2),
        ):
            with self.subTest(source=source):
                raw = (ROOT / "examples" / "telemetry" / f"{source}.jsonl").read_bytes()
                report = summarize(source, raw)
                self.assertEqual(report["input_sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(report["alert_count"], 1)
                self.assertEqual(report["non_alert_count"], line - 1)
                self.assertEqual(report["alerts"], [
                    {"rule_id": expected_rule, "native_severity": expected_level,
                     "timestamp_utc": "2026-01-01T12:01:02.003000Z", "line": line}
                ])
                for field in ("fixture", "192.0.2.20", "198.51.100.9", "flow_id", "signature", "src_ip"):
                    self.assertNotIn(field, json.dumps(report))

    def test_invalid_lines_fail_without_exposing_content(self):
        for raw in (
            b'{"rule":{},"rule":{"id":1,"level":2}}',
            b'{"rule":{"id":1,"level":true},"timestamp":"2026-01-01T12:01:02+00:00"}',
            b'{"rule":{"id":1,"level":2},"timestamp":"2026-01-01T12:01:02"}',
            b'private-string',
        ):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "^Invalid wazuh input at line 2$"):
                summarize("wazuh", b"\n" + raw)
        with self.assertRaisesRegex(ValueError, "5000 lines"):
            summarize("wazuh", b"\n" * (MAX_LINES + 1))

    @unittest.skipUnless(os.name == "posix", "Requires scoped POSIX file reads")
    def test_cli_reads_only_scoped_file(self):
        args = [sys.executable, "-m", "open_security_agent", "telemetry-summary", "wazuh"]
        result = subprocess.run(args + ["wazuh.jsonl", "--scope", "examples/telemetry"],
                                cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["alert_count"], 1)
        denied = subprocess.run(args + ["../assessment-artifact.json", "--scope", "examples/telemetry"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn("inside the declared input root", denied.stderr)
