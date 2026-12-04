import json
import unittest

from open_security_agent.catalog import ROOT
from open_security_agent.review import audit, compare, retest_manifests


class PolicyTest(unittest.TestCase):
    def test_retest_runs_rules_on_both_file_contents(self):
        before, after = [(ROOT / "examples" / stage / "pod.json").read_bytes() for stage in ("before", "after")]
        result = retest_manifests(before, after)
        self.assertNotEqual(result["before_sha256"], result["after_sha256"])
        self.assertEqual(result["checks_executed"], {"before": 18, "after": 18})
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

    def test_apparmor_selinux_sysctls_and_probe_hosts(self):
        def flagged(mutate):
            obj = json.loads((ROOT / "examples/after/pod.json").read_bytes())
            mutate(obj)
            report = audit(json.dumps(obj).encode(), "linux-policy")
            return {row["rule"]: row for row in report["observations"] if row["state"] == "review"}

        clean = flagged(lambda obj: None)
        for rule in ("K13", "K14", "K15", "K16"):
            self.assertNotIn(rule, clean)

        name = None
        def annotate(obj):
            nonlocal name
            name = obj["spec"]["containers"][0]["name"]
            obj["metadata"]["annotations"] = {"container.apparmor.security.beta.kubernetes.io/" + name: "unconfined"}
        rows = flagged(annotate)
        self.assertEqual(rows["K13"]["at"],
                         "/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1" + name)
        allowed = flagged(lambda obj: obj["metadata"].update(
            annotations={"container.apparmor.security.beta.kubernetes.io/x": "localhost/profile"}))
        self.assertNotIn("K13", allowed)
        self.assertIn("K13", flagged(lambda obj: obj["spec"]["containers"][0]["securityContext"].update(
            appArmorProfile={"type": "Unconfined"})))

        self.assertIn("K14", flagged(lambda obj: obj["spec"]["securityContext"].update(
            seLinuxOptions={"user": "system_u"})))
        self.assertNotIn("K14", flagged(lambda obj: obj["spec"]["securityContext"].update(
            seLinuxOptions={"type": "container_t", "level": "s0:c1"})))

        rows = flagged(lambda obj: obj["spec"]["containers"][0].update(
            lifecycle={"preStop": {"httpGet": {"host": "203.0.113.7", "port": 80}}}))
        self.assertTrue(rows["K15"]["at"].endswith("/lifecycle/preStop/httpGet/host"))
        self.assertNotIn("203.0.113.7", json.dumps(rows))

        rows = flagged(lambda obj: obj["spec"]["securityContext"].update(
            sysctls=[{"name": "net.ipv4.tcp_rmem", "value": "1"}, {"name": "kernel.msgmax", "value": "1"}]))
        self.assertEqual(rows["K16"]["at"], "/spec/securityContext/sysctls/1")

    def test_template_annotations_use_template_metadata(self):
        pod = json.loads((ROOT / "examples/after/pod.json").read_bytes())
        deployment = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "worker"},
                      "spec": {"template": {"metadata": {"annotations": {
                          "container.apparmor.security.beta.kubernetes.io/a": "unconfined"}},
                          "spec": pod["spec"]}}}
        rows = [row for row in audit(json.dumps(deployment).encode(), "linux-policy")["observations"]
                if row["rule"] == "K13" and row["state"] == "review"]
        self.assertEqual([row["at"] for row in rows],
                         ["/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1a"])
