import json
import unittest
from open_security_agent.catalog import ROOT
from open_security_agent.sarif import triage


class SarifTest(unittest.TestCase):
    def setUp(self):
        self.report=json.loads((ROOT/"examples/results.sarif").read_bytes())
        self.run=self.report["runs"][0]
        self.result=self.run["results"][0]

    def summarize(self):
        return triage(json.dumps(self.report).encode())["candidates"][0]

    def test_external_paths_are_omitted(self):
        for bad in ("https://a.invalid/source","/home/private/file","../outside","file:///secret","%2e%2e/test","C:%5cfoo"):
            self.result["locations"][0]["physicalLocation"]["artifactLocation"]={"uri":bad}
            self.assertIsNone(self.summarize()["path"])

    def test_first_location_and_rule_index(self):
        row=self.summarize()
        self.assertEqual((row["path"],row["line"],row["rule"]),("examples/before/sessions.html",2,"SESSION-01"))
        self.assertNotIn("Review form method",str(row))

    def test_indirect_artifact_and_suppression(self):
        self.result["locations"][0]["physicalLocation"]["artifactLocation"]={"index":0}
        self.run["artifacts"]=[{"location":{"uri":"lib/a.py"}}]
        self.result["suppressions"]=[{"kind":"external"}]
        row=self.summarize()
        self.assertEqual(row["path"],"lib/a.py")
        self.assertEqual(row["status"],"needs-review")
        self.assertTrue(row["suppression_recorded"])
