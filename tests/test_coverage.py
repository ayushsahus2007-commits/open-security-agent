import copy
import unittest
from pathlib import Path

from open_security_agent.coverage import AREAS, assess, capabilities
from open_security_agent.finding import parse

ROOT = Path(__file__).resolve().parents[1]


class CoverageTest(unittest.TestCase):
    def setUp(self):
        self.ledger = parse((ROOT / "examples/coverage-ledger.json").read_bytes())

    def test_omissions_are_explicit(self):
        result = assess(self.ledger)
        self.assertEqual(result["counts"], {
            "reviewed": 1, "pending": 1, "not-reviewed": len(AREAS) - 3, "out-of-scope": 1,
        })
        self.assertEqual({r["id"] for r in result["areas"]}, set(AREAS))
        self.assertNotIn(self.ledger["scope"], str(result))

    def test_scanner_intake_is_insufficient(self):
        self.ledger["areas"][0]["methods"] = ["scanner-report"]
        with self.assertRaisesRegex(ValueError, "beyond scanner intake"):
            assess(self.ledger)

    def test_reviewer_evidence_requires_valid_pointer_and_digest(self):
        row = self.ledger["areas"][0]
        for field, value in (("sha256", "not-a-digest"), ("pointer", "/bad~2escape")):
            changed = copy.deepcopy(self.ledger)
            changed["areas"][0]["evidence"][0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "evidence"):
                assess(changed)
        row["evidence"] = []
        with self.assertRaisesRegex(ValueError, "require evidence"):
            assess(self.ledger)

    def test_custom_future_scope_and_duplicate_rejection(self):
        custom = {"id": "custom-feature", "state": "pending", "reason": "New control to assess"}
        self.ledger["areas"].append(custom)
        rows = assess(self.ledger)["areas"]
        self.assertEqual(rows[-1]["id"], "custom-feature")
        self.ledger["areas"].append(custom)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            assess(self.ledger)

    def test_capabilities_separate_checks_and_imports(self):
        result = capabilities()
        self.assertIn("privileged", result["builtin_checks"]["kubernetes_json"])
        self.assertIn("osv-scanner", result["report_imports"])
        self.assertNotIn("assessment", result["schema"])
