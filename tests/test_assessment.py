import hashlib
import json
import unittest
from contextlib import closing
from unittest.mock import patch

from open_security_agent import assessment, catalog
from open_security_agent.__main__ import database

DIGEST = "a" * 64


class AssessmentTest(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(closing(database()))
        self.inv = json.loads((catalog.ROOT / "examples/assessment-inventory.json").read_bytes())

    def plan(self):
        return assessment.plan(self.db, json.dumps(self.inv).encode())

    def test_states_scope_and_order(self):
        self.inv["surfaces"][0]["artifacts"] = [
            {"kind": "role-matrix", "sha256": DIGEST, "pointer": "/raw-non-authoritative-text"},
        ]
        plan = self.plan()
        self.assertEqual(plan["surfaces"][0]["state"], "pending")
        self.assertEqual(plan["surfaces"][1]["state"], "needs-evidence")
        self.assertEqual(plan["surfaces"][0]["inventory_pointer"], "/surfaces/0")
        self.assertEqual(plan["handoffs"][:2], ["red", "security-review"])
        self.assertNotIn("/raw-non-authoritative-text", str(plan))
        self.assertIn("ci-and-release", plan["undeclared_areas"])
        for context in plan["context"]:
            note = context["note"]
            data = (catalog.ROOT / note["path"]).read_bytes()
            self.assertEqual(note["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(data.decode().splitlines()[note["line"] - 1], "## " + note["heading"])
            self.assertEqual(note["trust"], "reference-only")

    def test_all_context_mappings_are_valid(self):
        self.inv["surfaces"] = [{"id": area, "area": area, "priority": "normal", "artifacts": []}
                                for area in assessment.GUIDANCE]
        result = self.plan()
        self.assertEqual(len(result["context"]), len(assessment.GUIDANCE))
        self.assertFalse(result["undeclared_areas"])

    def test_mode_and_input_enforcement(self):
        self.inv["surfaces"][0]["artifacts"] = [{"kind": "source", "sha256": DIGEST, "pointer": "/files/0"}]
        for mode in ("black-box", "gray-box"):
            self.inv["mode"] = mode
            with self.assertRaisesRegex(ValueError, "outside the selected assessment mode"):
                self.plan()
        self.inv["mode"] = "white-box"
        self.assertEqual(self.plan()["surfaces"][0]["state"], "pending")
        self.inv["surfaces"][0]["target_url"] = "https://example.invalid"
        with self.assertRaisesRegex(ValueError, "Surface fields"):
            self.plan()
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            assessment.plan(self.db, b'{"revision":"a","revision":"b"}')

    def test_corrupt_authoritative_file_is_rejected(self):
        with patch("open_security_agent.catalog.hashlib.sha256") as digest:
            digest.return_value.hexdigest.return_value = "wrong"
            with self.assertRaisesRegex(ValueError, "failed integrity check"):
                self.plan()

    def test_evidence_verification_distinguishes_reference_states(self):
        raw = b'{"a/b":{"~key":[null]},"private":"value-should-not-appear"}'
        invalid = b'{"decision":"allow","decision":"deny"}'
        self.inv["surfaces"][0]["artifacts"] = [
            {"kind": "observation", "sha256": hashlib.sha256(value).hexdigest(), "pointer": pointer}
            for value, pointer in ((raw, "/a~1b/~0key/0"), (raw, "/a~1b/~0key/00"), (raw + b" ", ""),
                                   (invalid, "/decision"))
        ]
        result = assessment.verify_evidence(json.dumps(self.inv).encode(), [raw, invalid])
        self.assertEqual([row["state"] for row in result["references"]],
                         ["verified-reference", "missing-pointer", "missing-document", "invalid-document"])
        self.assertNotIn("value-should-not-appear", str(result))
        self.assertNotIn("/a~1b/~0key/0", str(result))
