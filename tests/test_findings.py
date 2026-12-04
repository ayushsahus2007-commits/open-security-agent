import json
import os
import tempfile
import unittest
from pathlib import Path

from open_security_agent import finding
from open_security_agent.inputs import read_scoped
from open_security_agent.replay import demo

EXPORTS = Path(__file__).resolve().parents[1] / "examples/scanner-exports"


class FindingTest(unittest.TestCase):
    def test_supported_exports_and_sarif(self):
        expected = {"checkov": 2, "gitleaks": 1, "osv": 1}
        for tool, count in expected.items():
            with self.subTest(tool=tool):
                raw = (EXPORTS / f"{tool}.json").read_bytes()
                report = finding.scan(tool, raw)
                self.assertEqual(len(report["findings"]), count)
                self.assertTrue(finding.verify(report, raw)["input_verified"])
                self.assertFalse(finding.verify(report, raw + b" ")["input_verified"])
                self.assertEqual(len(finding.sarif(report)["runs"][0]["results"]), count)
                self.assertNotIn("fixture-value-never-export", json.dumps(report))
        checkov = finding.scan("checkov", (EXPORTS / "checkov.json").read_bytes())
        self.assertEqual(len(checkov["findings"][0]["evidence"]), 2)

    def test_missing_candidate_alone_does_not_close_retest(self):
        old = finding.scan("gitleaks", (EXPORTS / "gitleaks.json").read_bytes())
        new = finding.scan("gitleaks", b"[]")
        key = old["findings"][0]["id"]
        self.assertEqual(finding.compare_reports(old, new)["not_reported_after"], [key])
        self.assertEqual(finding.retest(old,new,key,"skipped","pass")["state"], "unresolved")
        self.assertEqual(finding.retest(old,new,key,"fail","pass")["state"], "review-ready")

    def test_incident_replay_distinguishes_alert_and_telemetry_gap(self):
        report = demo()
        self.assertEqual(report["alerts"], [
            {"rule": "repeat-denial", "pointer": "/events/3"},
            {"rule": "grant-after-revocation", "pointer": "/events/7"},
        ])
        self.assertEqual(report["telemetry_gaps"], 1)

    def test_untrusted_fields(self):
        raw = b'[{"RuleID":"dummy","File":"../../private","StartLine":true,"Description":"untrusted prose"}]'
        result = finding.scan("gitleaks", raw)
        row = result["findings"][0]
        self.assertIsNone(row["path"])
        self.assertIsNone(row["line"])
        self.assertNotIn("untrusted prose", json.dumps(result))
        row["evidence"][0]["pointer"] = "https://invalid.example"
        with self.assertRaises(ValueError):
            finding.sarif(result)

    @unittest.skipUnless(os.name == "posix", "POSIX scoped reader")
    def test_reader_blocks_link_and_special_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "normal.json").write_text("[]")
            (root / "linked.json").symlink_to(root / "normal.json")
            (root / "linked-dir").symlink_to(root, target_is_directory=True)
            os.mkfifo(root / "pipe")
            self.assertEqual(read_scoped(root, "normal.json"), b"[]")
            for name in ("../private", "/etc/passwd", "linked.json", "linked-dir/normal.json", "pipe"):
                with self.subTest(name=name), self.assertRaises((ValueError, OSError)):
                    read_scoped(root, name)
