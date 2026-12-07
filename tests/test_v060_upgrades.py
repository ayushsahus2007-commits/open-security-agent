"""Tests for v0.6.0 upgrades: crypto-inventory noise filtering, K07-K16 observed values, and Kubernetes cluster review."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent.crypto_inventory import classify_surface, inventory, inventory_directory
from open_security_agent.review import audit, audit_cluster, retest_cluster_manifests

ROOT = Path(__file__).resolve().parents[1]


class CryptoNoiseFilteringTest(unittest.TestCase):
    def test_surface_classification_and_comment_filtering(self):
        self.assertEqual(classify_surface("src/auth/jwt.ts"), "production")
        self.assertEqual(classify_surface("test/jwt.spec.ts"), "test-or-doc")
        self.assertEqual(classify_surface("src/auth/jwt.test.ts"), "test-or-doc")
        self.assertEqual(classify_surface("docs/security.md"), "test-or-doc")
        self.assertEqual(classify_surface("examples/crypto/service-config.txt"), "test-or-doc")
        self.assertEqual(classify_surface("config/service-config.txt"), "production")

        sample = b"# legacy md5 note\n// old sha1 comment\nconst alg = 'RS256'; // fallback DES\n"
        all_hits = inventory(sample, "src/auth.ts")
        by_alg = {row["algorithm"]: row["in_comment"] for row in all_hits["candidates"]}
        self.assertEqual(by_alg, {"MD5": True, "SHA-1": True, "RSA": False, "DES": True})

        code_hits = inventory(sample, "src/auth.ts", ignore_comments=True)
        self.assertEqual([row["algorithm"] for row in code_hits["candidates"]], ["RSA"])

    def test_directory_production_only_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "docs").mkdir()
            (root / "src" / "crypto.py").write_text("# comment md5\nkex = 'X25519'\n", encoding="utf-8")
            (root / "tests" / "test_crypto.py").write_text("digest = 'sha1'\n", encoding="utf-8")
            (root / "docs" / "notes.md").write_text("Avoid DES and RC4.\n", encoding="utf-8")

            full = inventory_directory(root)
            self.assertEqual(full["files_with_candidates"], 3)
            self.assertEqual(full["production_summary"], {
                "files_with_candidates": 1,
                "candidates": 1,
                "by_class": {"quantum-vulnerable": 1},
            })

            prod = inventory_directory(root, production_only=True)
            self.assertTrue(prod["production_only"])
            self.assertEqual(prod["files_with_candidates"], 1)
            self.assertEqual([f["path"] for f in prod["files"]], ["src/crypto.py"])
            self.assertEqual([c["algorithm"] for c in prod["files"][0]["candidates"]], ["X25519"])


class KubernetesObservedAndClusterTest(unittest.TestCase):
    def test_k07_to_k16_populate_non_null_sanitized_observed_and_exact_pointers(self):
        pod = json.loads((ROOT / "examples/after/pod.json").read_bytes())
        pod["spec"]["volumes"] = [
            {"name": "ok", "emptyDir": {}},
            {"name": "bad", "hostPath": {"path": "/secret/host/dir"}},
        ]
        pod["spec"]["containers"][0]["ports"] = [
            {"containerPort": 8080},
            {"containerPort": 8443, "hostPort": 8443},
        ]
        report = audit(json.dumps(pod).encode(), "linux-policy")
        self.assertNotIn("/secret/host/dir", json.dumps(report))
        for row in report["observations"]:
            self.assertIsNotNone(row["observed"], row["id"])
        by_rule = {row["rule"]: row for row in report["observations"] if row["state"] == "review"}
        self.assertEqual(by_rule["K07"]["at"], "/spec/volumes/1")
        self.assertEqual(by_rule["K07"]["observed"], ["hostPath"])
        self.assertEqual(by_rule["K12"]["at"], "/spec/containers/0/ports/1/hostPort")
        self.assertEqual(by_rule["K12"]["observed"], 8443)

    def test_cluster_rbac_service_secret_networkpolicy_and_retest(self):
        role_bad = json.dumps({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "ops-role"},
            "rules": [{"apiGroups": ["*"], "resources": ["secrets"], "verbs": ["*"]}],
        }).encode()
        role_good = json.dumps({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "ops-role"},
            "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}],
        }).encode()
        retest = retest_cluster_manifests(role_bad, role_good)
        outcomes = {row["id"].split("/")[-1]: row["outcome"] for row in retest["changes"]}
        self.assertEqual(outcomes, {"C01": "corrected-declaration", "C02": "corrected-declaration", "C03": "corrected-declaration"})

        bundle = json.dumps({
            "apiVersion": "v1",
            "kind": "List",
            "metadata": {"name": "perimeter"},
            "items": [
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "ClusterRoleBinding",
                    "metadata": {"name": "anon-admin"},
                    "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
                    "subjects": [{"kind": "Group", "name": "system:unauthenticated"}],
                },
                {
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": "public-nodeport", "namespace": "prod"},
                    "spec": {"type": "NodePort", "ports": [{"port": 80, "nodePort": 30080}]},
                },
                {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {"name": "db-creds", "namespace": "prod"},
                    "stringData": {"PASSWORD_KEY_NEVER_ECHO": "SUPER_SECRET_VALUE_NEVER_ECHO"},
                },
                {
                    "apiVersion": "networking.k8s.io/v1",
                    "kind": "NetworkPolicy",
                    "metadata": {"name": "wide-open", "namespace": "prod"},
                    "spec": {
                        "podSelector": {},
                        "policyTypes": ["Ingress"],
                        "ingress": [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
                    },
                },
            ],
        }).encode()
        bundle_report = audit_cluster(bundle)
        serialized = json.dumps(bundle_report)
        self.assertNotIn("PASSWORD_KEY_NEVER_ECHO", serialized)
        self.assertNotIn("SUPER_SECRET_VALUE_NEVER_ECHO", serialized)
        self.assertTrue(all(row["state"] == "review" for row in bundle_report["observations"]))

    def test_cli_review_cluster(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "svc.json"
            manifest.write_text(json.dumps({
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "internal-api"},
                "spec": {"type": "ClusterIP", "ports": [{"port": 443}]},
            }), encoding="utf-8")
            res = subprocess.run(
                [sys.executable, "-m", "open_security_agent", "review-cluster", str(manifest)],
                cwd=ROOT, capture_output=True, text=True, check=True,
            )
            payload = json.loads(res.stdout)
            self.assertEqual(payload["observations"][0]["state"], "pass")


if __name__ == "__main__":
    unittest.main()
