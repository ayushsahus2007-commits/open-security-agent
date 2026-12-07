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


class HandshakeQualityTest(unittest.TestCase):
    def test_offers_and_signature_names_are_not_selections(self):
        for rows in (
            [{"id": "PFS_curves", "finding": "X25519MLKEM768 X25519"}],
            [{"id": "negotiated_group", "finding": "ML-DSA-65"}],
            [{"id": "negotiated_group", "finding": "X25519MLKEM768 disabled"}],
            [{"id": "negotiated_group", "finding": value} for value in ("X25519MLKEM768", "X25519")],
        ):
            result = inspect_handshake("testssl-json", json.dumps(rows).encode())
            self.assertFalse(result["pqc_key_exchange_verified"])
            self.assertIsNone(result["negotiated_key_exchange"])

    def test_offered_protocol_and_certificate_are_separate_from_peer_handshake(self):
        rows = [{"id": "TLS1_3", "finding": "offered (OK)"},
                {"id": "cert_signatureAlgorithm", "finding": "ML-DSA-65"}]
        result = inspect_handshake("testssl-json", json.dumps(rows).encode())
        self.assertIsNone(result["protocol"])
        self.assertIsNone(result["signature_algorithm"])
        self.assertEqual(result["offered_protocols"], ["TLSv1.3"])
        self.assertEqual(result["certificate_signature_algorithm"], "ML-DSA")

    def test_conflicting_connections_require_separate_reports(self):
        raw = b"Negotiated TLS1.3 group: X25519MLKEM768\nNegotiated TLS1.3 group: X25519\n"
        self.assertFalse(inspect_handshake("openssl-sclient", raw)["pqc_key_exchange_verified"])
        with self.assertRaisesRegex(ValueError, "one endpoint"):
            inspect_handshake("testssl-json", b'{"scanResult":[{"protocols":[]},{"protocols":[]}]}')
