"""Tests for v0.8.0 Sigma validator, SOC alert fusion, workflow ledger verification, and PQC migration planner."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent import crypto_evidence, pqc_readiness, sigma_check, soc_fusion

ROOT = Path(__file__).resolve().parents[1]


class SigmaValidatorTest(unittest.TestCase):
    def test_valid_and_flawed_sigma_rules(self):
        good_yaml = b"""title: Suspicious Encoded PowerShell
id: 11111111-2222-3333-4444-555555555555
status: stable
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image: powershell.exe
    CommandLine: '*-enc*'
  condition: selection
falsepositives:
  - Approved admin scripts
tags:
  - attack.execution
  - attack.t1059.001
"""
        ok = sigma_check.validate_sigma(good_yaml, "rules/ps.yml")
        self.assertEqual(ok["state"], "pass", ok["checks"])
        self.assertNotIn("Approved admin scripts", json.dumps(ok))

        bad_json = json.dumps({
            "title": "Noisy Wildcard Rule",
            "id": "bad-rule-1",
            "status": "experimental",
            "level": "medium",
            "logsource": {},
            "detection": {
                "selection": {"CommandLine": "*x*"},
                "unused_sel": {"Image": "cmd.exe"},
                "condition": "selection and missing_ref",
            },
            "tags": ["attack.NOT_VALID"],
        }).encode("utf-8")
        bad = sigma_check.validate_sigma(bad_json, "rules/bad.json")
        self.assertEqual(bad["state"], "review")
        failed = {c["rule"] for c in bad["checks"] if c["state"] == "review"}
        self.assertEqual(failed, {"S02", "S03", "S04", "S05", "S06"})


class SocFusionAndWorkflowLedgerTest(unittest.TestCase):
    def test_ocsf_and_wazuh_alert_fusion_compresses_without_pii(self):
        ocsf_lines = "\n".join([
            json.dumps({
                "finding_info": {"uid": "RULE-42"},
                "severity_id": 4,
                "time_dt": "2026-12-06T10:02:00Z",
                "src_endpoint": {"ip": "198.51.100.77"},
                "attacks": [{"technique": {"uid": "T1078"}}],
            }),
            json.dumps({
                "finding_info": {"uid": "RULE-42"},
                "severity_id": 4,
                "time_dt": "2026-12-06T10:09:00Z",
                "src_endpoint": {"ip": "198.51.100.78"},
                "attacks": [{"technique": {"uid": "T1078"}}],
            }),
            json.dumps({
                "finding_info": {"uid": "RULE-99"},
                "severity_id": 2,
                "time_dt": "2026-12-06T10:20:00Z",
            }),
        ]).encode("utf-8")
        fused = soc_fusion.fuse_alerts("ocsf", ocsf_lines)
        self.assertEqual(fused["raw_alert_count"], 3)
        self.assertEqual(fused["case_count"], 2)
        self.assertEqual(fused["compression_ratio"], 1.5)
        self.assertTrue(fused["containment_requires_human_approval"])
        self.assertNotIn("198.51.100", json.dumps(fused))

    def test_workflow_ledger_verifies_chain_freshness_and_approval_gates(self):
        art = b'{"revision":"v1"}'
        art_hash = hashlib.sha256(art).hexdigest()
        s1 = {
            "step_id": "step-1", "role": "red", "action_class": "read-only",
            "input_sha256s": [art_hash], "prev_step_sha256": "genesis",
        }
        s1["step_sha256"] = soc_fusion.compute_step_hash(s1)
        s2 = {
            "step_id": "step-2", "role": "blue", "action_class": "containment",
            "input_sha256s": [art_hash], "prev_step_sha256": s1["step_sha256"],
            "human_approval_ref": "APPROVAL-2026-99",
        }
        s2["step_sha256"] = soc_fusion.compute_step_hash(s2)
        ledger = {"schema": "open-security-agent/workflow-run@1", "revision": "v1", "steps": [s1, s2]}
        ok = soc_fusion.verify_workflow_ledger(json.dumps(ledger).encode("utf-8"), [art])
        self.assertEqual(ok["verdict"], "chain-consistent-unsigned")
        self.assertTrue(ok["chain_valid"])

        anchored = soc_fusion.verify_workflow_ledger(
            json.dumps(ledger).encode("utf-8"), [art], expected_head_sha256=s2["step_sha256"]
        )
        self.assertEqual(anchored["verdict"], "head-anchored-consistent")

        # Changed artifact -> stale-inputs
        stale = soc_fusion.verify_workflow_ledger(json.dumps(ledger).encode("utf-8"), [b'{"revision":"v2"}'])
        self.assertEqual(stale["verdict"], "stale-inputs")

        # Missing human_approval_ref on containment -> blocked-invalid-approval
        s2_unapproved = dict(s2)
        del s2_unapproved["human_approval_ref"]
        s2_unapproved["step_sha256"] = soc_fusion.compute_step_hash(s2_unapproved)
        blocked = soc_fusion.verify_workflow_ledger(
            json.dumps({"schema": "open-security-agent/workflow-run@1", "revision": "v1", "steps": [s1, s2_unapproved]}).encode(),
            [art],
        )
        self.assertEqual(blocked["verdict"], "blocked-invalid-approval")


class PqcMigrationPlanTest(unittest.TestCase):
    def test_pqc_plan_classifies_waves_and_readiness_tiers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "tls.py").write_text("verify = False\nkex = 'X25519'\nold = 'Kyber768'\n", encoding="utf-8")
            (root / "go.mod").write_text("module demo\n\ngo 1.22\n", encoding="utf-8")

            plan = pqc_readiness.build_pqc_plan(root)
            self.assertEqual(plan["readiness_tier"], "classical-misuse-detected")
            self.assertGreater(plan["wave_counts"]["wave_0_immediate_misuse_and_broken"], 0)
            self.assertGreater(plan["wave_counts"]["wave_1_hndl_key_exchange_by_2030"], 0)
            self.assertGreater(plan["wave_counts"]["wave_2_pre_standard_and_prototyping"], 0)
            self.assertGreater(plan["wave_counts"]["wave_4_runtime_upgrades"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "tls.conf").write_text("groups = X25519MLKEM768;\n", encoding="utf-8")
            hs = crypto_evidence.inspect_handshake("openssl-sclient", (ROOT / "examples/crypto/tls-handshake.txt").read_bytes())
            clean = pqc_readiness.build_pqc_plan(root, handshake_reports=[hs])
            self.assertEqual(clean["readiness_tier"], "pqc-handshake-evidenced")
            self.assertEqual(clean["verified_pqc_handshakes"], 1)

    def test_cli_discover_and_pqc_plan(self):
        res = subprocess.run(
            [sys.executable, "-m", "open_security_agent", "discover", "--scope", "examples/crypto", "--emit-inventory"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        inv = json.loads(res.stdout)
        self.assertEqual(inv["schema"], "open-security-agent/assessment-input@1")

        res2 = subprocess.run(
            [sys.executable, "-m", "open_security_agent", "pqc-plan", "--scope", "examples/crypto"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(res2.stdout)["schema"], "open-security-agent/pqc-migration-plan@1")


if __name__ == "__main__":
    unittest.main()
