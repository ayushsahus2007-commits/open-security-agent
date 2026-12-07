"""Regression tests for the distinction between crypto declarations and observations."""
import json
import unittest
from open_security_agent.crypto_evidence import import_cbom, inspect_handshake


class InventoryQualityTest(unittest.TestCase):
    def test_unknown_asset_cannot_self_certify(self):
        assets = [
            {"type": "cryptographic-asset", "name": name,
             "cryptoProperties": {"assetType": kind, "algorithmProperties": {"primitive": "kem", "nistQuantumSecurityLevel": 5}}}
            for name, kind in (("vendor-secret", "algorithm"), ("ML-KEM disabled", "algorithm"),
                               ("ML-KEM", "certificate"), ("ML-KEM-768", "algorithm"))]
        bom = {"specVersion": "1.7", "bomFormat": "CycloneDX",
               "metadata": {"component": {"components": assets[:1]}}, "components": [{"components": assets[1:]}]}
        result = import_cbom(json.dumps(bom).encode())
        self.assertEqual(result["by_class"], {"unclassified": 3, "post-quantum": 1})
        self.assertEqual(result["assets"][0]["pointer"], "/metadata/component/components/0")
        self.assertEqual(result["assets"][-1]["pointer"], "/components/0/components/2")
        self.assertNotIn("vendor-secret", str(result))

    def test_global_component_budget(self):
        bom = {"specVersion": "1.7", "bomFormat": "CycloneDX", "components": [{"components": [{}] * 2000}]}
        with self.assertRaises(ValueError):
            import_cbom(json.dumps(bom).encode())
