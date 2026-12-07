import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from open_security_agent import final_report
from open_security_agent.catalog import ROOT
from open_security_agent.inputs import _read_windows, read_bounded as read_local


class FinalReportTest(unittest.TestCase):
    def setUp(self):
        self.ledger = (ROOT / "examples/coverage-ledger.json").read_bytes()
        self.proof = (ROOT / "examples/before/pod.json").read_bytes()

    def test_real_reference_and_absence(self):
        found = final_report.assemble(self.ledger, [self.proof])
        missing = final_report.assemble(self.ledger, [self.proof + b" "])
        self.assertEqual(found["counts"]["references-verified"], 1)
        self.assertEqual(missing["counts"]["evidence-gap"], 1)
        self.assertEqual(missing["counts"]["references-verified"], 0)
        self.assertEqual(found["counts"]["pending"], 1)
        self.assertEqual(found["counts"]["out-of-scope"], 1)
        md = final_report.markdown(found)
        self.assertIn("/areas/0/evidence/0", md)
        self.assertIn("cryptography | not-reviewed", md)
        self.assertNotIn("invoice-worker", md)

    def test_executed_retest_is_separate_from_ledger_declarations(self):
        pair = [self.proof, (ROOT / "examples/after/pod.json").read_bytes()]
        report = final_report.assemble(self.ledger, [], pair)
        self.assertEqual(report["counts"]["references-verified"], 0)
        run = report["manifest_retest"]
        self.assertEqual(run["checks_executed"], {"before": 18, "after": 18})
        self.assertEqual(run["referenced_in_ledger"], {"before": True, "after": False})
        self.assertEqual(run["rules_requiring_followup_or_changed"]["K01"]["corrected"], 1)
        self.assertEqual(run["rules_requiring_followup_or_changed"]["K08"]["review"], 1)
        self.assertIn("Executed Kubernetes policy retest", final_report.markdown(report))

    def test_invalid_ref_and_partial_evidence(self):
        ledger = json.loads(self.ledger)
        refs = ledger["areas"][0]["evidence"]
        refs.append({**refs[0], "pointer": "/private-marker"})
        invalid = b'{"x":1,"x":2}'
        refs.append({"sha256": hashlib.sha256(invalid).hexdigest(), "pointer": ""})
        report = final_report.assemble(json.dumps(ledger).encode(), [self.proof, invalid])
        row = next(row for row in report["areas"] if row["id"] == "infrastructure")
        self.assertEqual([r["state"] for r in row["references"]], ["verified-reference", "missing-pointer", "invalid-document"])
        self.assertEqual(row["state"], "evidence-gap")
        self.assertNotIn("private-marker", str(report))
        for artifacts in [[self.proof] * 9, [b"x" * (512 * 1024 + 1)]]:
            with self.assertRaises(ValueError):
                final_report.assemble(self.ledger, artifacts)

    def test_explicit_local_file_reads_are_bounded(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "input.json"
            path.write_bytes(b"0123")
            with self.assertRaises(ValueError):
                read_local(path, limit=3)
            self.assertEqual(read_local(path, limit=4), b"0123")
            if hasattr(os, "mkfifo"):
                path.unlink()
                os.mkfifo(path)
                with self.assertRaises(ValueError):
                    read_local(path)

    def test_unverified_windows_handle_is_refused(self):
        with tempfile.TemporaryDirectory() as name, patch("open_security_agent.inputs._final_path", return_value=None):
            (Path(name) / "input.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "verify the final path"):
                _read_windows(Path(name), PurePosixPath("input.json"), 100)

    def test_normalize_action_imports_its_own_checkout(self):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            (work / "open_security_agent.py").write_text("raise RuntimeError('unexpected import')")
            action = ROOT / ".github/actions/normalize-evidence/normalize.py"
            env = {**os.environ, "PYTHONPATH": str(work)}
            result = subprocess.run([sys.executable, "-I", str(action), "scan", "gitleaks", "gitleaks.json",
                                     "--scope", str(ROOT / "examples/scanner-exports")], cwd=work, env=env,
                                    capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(result.stdout)["tool"], "gitleaks")
