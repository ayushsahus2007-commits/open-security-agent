import json
import unittest

from open_security_agent.catalog import ROOT
from open_security_agent.review import audit, compare, retest_manifests


class PolicyTest(unittest.TestCase):
    def test_retest_runs_rules_on_both_file_contents(self):
        before, after = [(ROOT / "examples" / stage / "pod.json").read_bytes() for stage in ("before", "after")]
        result = retest_manifests(before, after)
        self.assertNotEqual(result["before_sha256"], result["after_sha256"])
        self.assertEqual(result["checks_executed"], {"before": 12, "after": 12})
        states = {row["id"].split("/")[-1]: row for row in result["changes"]}
        self.assertEqual(states["K01"]["outcome"], "corrected-declaration")
        self.assertEqual(states["K08"]["before"], "review")
        self.assertEqual(states["K08"]["after"], "review")
        with self.assertRaisesRegex(ValueError, "same review profile"):
            compare(audit(before), audit(after, "linux-policy"))

    def test_context_override_host_controls_and_redaction(self):
        obj = json.loads((ROOT / "examples/after/pod.json").read_bytes())
        spec = obj["spec"]
        spec.update({"hostIPC": True, "volumes": [{"name": "example", "hostPath": {"path": "/private/dummy"}}]})
        spec["securityContext"]["seccompProfile"] = {"type": "RuntimeDefault"}
        spec["containers"][0]["securityContext"].update({
            "seccompProfile": {"type": "Unconfined"}, "runAsUser": 0, "capabilities": {"drop": ["ALL"]},
        })
        report = audit(json.dumps(obj).encode(), "linux-policy")
        rows = {row["rule"]: row for row in report["observations"]}
        self.assertNotIn("/private/dummy", json.dumps(report))
        for rule in ("K06", "K07", "K08", "K09"):
            self.assertEqual(rows[rule]["state"], "review")
        self.assertEqual(rows["K10"]["state"], "pass")
