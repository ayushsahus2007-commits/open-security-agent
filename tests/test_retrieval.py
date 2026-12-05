import json
import unittest
from contextlib import closing
from unittest.mock import patch

from open_security_agent.__main__ import database
from open_security_agent.catalog import ROOT, retrieve


class RetrievalTest(unittest.TestCase):
    def test_ranked_citations_and_abstention(self):
        cases = json.loads((ROOT / "evaluation/retrieval-cases.json").read_text())
        with closing(database()) as db:
            for query, domain, expected, mode in cases:
                with self.subTest(query=query):
                    result = retrieve(db, query, limit=1, domain=domain)
                    self.assertEqual(result["mode"], mode)
                    if expected is None:
                        self.assertEqual(result["notes"], [])
                        continue
                    self.assertEqual(result["notes"][0]["id"], expected)
                    citation = result["notes"][0]
                    self.assertEqual(citation["trust"], "reference-only")
                    lines = (ROOT / citation["path"]).read_text().splitlines()
                    self.assertEqual(lines[citation["line"] - 1].lstrip("# "), citation["heading"])
                    if mode == "partial":
                        self.assertGreaterEqual(len(citation["matched_terms"]), 2)

    def test_corrupt_article_cannot_be_returned(self):
        with closing(database()) as db, patch("open_security_agent.catalog.hashlib.sha256") as digest:
            digest.return_value.hexdigest.return_value = "wrong"
            with self.assertRaisesRegex(ValueError, "failed integrity check"):
                retrieve(db, "SQL injection", limit=1, domain="web")
