import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent.crypto_evidence import import_cbom, inspect_handshake, inspect_x509_pem
from open_security_agent.crypto_inventory import (
    compare_inventories,
    detect_runtime_signals,
    inventory,
    inventory_directory,
    to_cbom,
)

ROOT = Path(__file__).resolve().parents[1]


# --- Minimal DER encoder for synthetic X.509 certificate fixtures ---

def _der_len(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag, body):
    return bytes([tag]) + _der_len(len(body)) + body


def _der_oid(oid_str):
    parts = [int(x) for x in oid_str.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for val in parts[2:]:
        if val == 0:
            out.append(0)
            continue
        chunks = []
        while val:
            chunks.append(val & 0x7F)
            val >>= 7
        for idx, chunk in enumerate(reversed(chunks)):
            out.append(chunk | (0x80 if idx < len(chunks) - 1 else 0))
    return _der_tlv(0x06, bytes(out))


def _der_int(value):
    if value == 0:
        raw = b"\x00"
    else:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _synthetic_cert_pem(sig_oid, pk_oid, not_before, not_after, *, pk_param_oid=None, rsa_bits=None):
    alg_id = _der_tlv(0x30, _der_oid(sig_oid))
    pk_alg_parts = _der_oid(pk_oid) + (_der_oid(pk_param_oid) if pk_param_oid else b"")
    pk_alg_id = _der_tlv(0x30, pk_alg_parts)
    if rsa_bits is not None:
        modulus = (1 << (rsa_bits - 1)) | 1
        rsa_seq = _der_tlv(0x30, _der_int(modulus) + _der_int(65537))
        spki_bits = _der_tlv(0x03, b"\x00" + rsa_seq)
    else:
        spki_bits = _der_tlv(0x03, b"\x00" + b"\x04" + b"\x11" * 32)
    spki = _der_tlv(0x30, pk_alg_id + spki_bits)
    # Deliberately embed a secret sentinel in Subject/Issuer to prove it is never echoed.
    name_seq = _der_tlv(0x30, _der_tlv(0x31, _der_tlv(0x30, _der_oid("2.5.4.3") + _der_tlv(0x0C, b"SECRET_CN_NEVER_ECHO"))))
    validity = _der_tlv(0x30, _der_tlv(0x18, not_before.encode("ascii")) + _der_tlv(0x18, not_after.encode("ascii")))
    tbs = _der_tlv(0x30,
                   _der_tlv(0xA0, _der_int(2))
                   + _der_int(1)
                   + alg_id
                   + name_seq
                   + validity
                   + name_seq
                   + spki)
    cert_der = _der_tlv(0x30, tbs + alg_id + _der_tlv(0x03, b"\x00\xAA\xBB"))
    b64 = base64.encodebytes(cert_der)
    return b"-----BEGIN CERTIFICATE-----\n" + b64 + b"-----END CERTIFICATE-----\n"


class CryptoUpgradesTest(unittest.TestCase):
    def test_new_pqc_and_classical_rules(self):
        def labels(text):
            return [(r["class"], r["algorithm"]) for r in inventory(text.encode())["candidates"]]

        self.assertEqual(labels("sig = MLDSA65-Ed25519"), [("hybrid-signature", "Composite-ML-DSA")])
        self.assertEqual(labels("kex = X448MLKEM1024"), [("hybrid-key-exchange", "X448MLKEM1024")])
        self.assertEqual(labels("firmware = HSS-LMS"), [("post-quantum", "LMS/HSS")])
        self.assertEqual(labels("cipher = AES-128-GCM"), [("grover-margin", "AES-128")])
        self.assertEqual(labels("proto = TLSv1.0 SSLv3 Blowfish"),
                         [("classically-weak", "Blowfish"), ("classically-weak", "Legacy TLS/SSL")])
        # TLS 1.2 and 1.3 must NOT trigger Legacy TLS/SSL
        self.assertEqual(labels("ssl_protocols TLSv1.2 TLSv1.3;"), [])

    def test_runtime_version_floors_and_liboqs(self):
        old_go = detect_runtime_signals(b"module example.com/app\n\ngo 1.22.4\n", "go.mod")
        self.assertEqual(len(old_go), 1)
        self.assertEqual((old_go[0]["component"], old_go[0]["status"]), ("go", "below-pqc-floor"))

        new_go = detect_runtime_signals(b"module example.com/app\n\ngo 1.24.1\n", "go.mod")
        self.assertEqual(new_go, [])

        docker = detect_runtime_signals(
            b"FROM eclipse-temurin:17-jre\nRUN apt-get install openssl=3.0.13 liboqs\n",
            "Dockerfile",
        )
        components = {(row["component"], row["status"]) for row in docker}
        self.assertIn(("jdk", "below-pqc-floor"), components)
        self.assertIn(("openssl", "below-pqc-floor"), components)
        self.assertIn(("liboqs", "prototyping-only"), components)

    def test_directory_scan_cbom_export_import_and_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("rsa_2048 md5", encoding="utf-8")
            (root / "src" / "tls.conf").write_text("tls_groups = X25519;\n", encoding="utf-8")
            (root / "go.mod").write_text("module x\n\ngo 1.22\n", encoding="utf-8")
            (root / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00rsa")

            before = inventory_directory(root)
            self.assertEqual(before["schema"], "open-security-agent/crypto-inventory-directory@1")
            self.assertEqual(before["files_scanned"], 2)
            self.assertEqual(before["by_class"], {"quantum-vulnerable": 1})
            self.assertEqual(len(before["runtime_signals"]), 1)

            cbom = to_cbom(before)
            self.assertEqual((cbom["bomFormat"], cbom["specVersion"]), ("CycloneDX", "1.7"))
            self.assertEqual(cbom["components"][0]["name"], "X25519")

            triaged = import_cbom(json.dumps(cbom).encode("utf-8"))
            self.assertEqual(triaged["schema"], "open-security-agent/cbom-triage@1")
            self.assertEqual(triaged["by_class"], {"quantum-vulnerable": 1})

            # Upgrade config to hybrid X25519MLKEM768 -> verdict must be progress
            (root / "src" / "tls.conf").write_text("tls_groups = X25519MLKEM768;\n", encoding="utf-8")
            after_good = inventory_directory(root)
            diff_good = compare_inventories(before, after_good)
            self.assertEqual(diff_good["verdict"], "progress")
            self.assertEqual(len(diff_good["pqc_adopted"]), 1)
            self.assertEqual(len(diff_good["vulnerable_removed"]), 1)

            # Introduce MD5 -> verdict must be regression
            (root / "src" / "tls.conf").write_text("tls_groups = X25519MLKEM768;\nhash = md5\n", encoding="utf-8")
            after_bad = inventory_directory(root)
            diff_bad = compare_inventories(after_good, after_bad)
            self.assertEqual(diff_bad["verdict"], "regression")
            self.assertEqual(diff_bad["regressions"][0]["algorithm"], "MD5")

    def test_handshake_evidence_tls_ssh_and_testssl(self):
        tls_raw = (ROOT / "examples/crypto/tls-handshake.txt").read_bytes()
        tls = inspect_handshake("openssl-sclient", tls_raw)
        self.assertTrue(tls["pqc_key_exchange_verified"])
        self.assertEqual(tls["key_exchange_posture"], "hybrid-pqc")
        self.assertEqual(tls["negotiated_key_exchange"], "X25519MLKEM768")

        ssh_raw = (ROOT / "examples/crypto/ssh-handshake.txt").read_bytes()
        ssh = inspect_handshake("ssh-verbose", ssh_raw)
        self.assertTrue(ssh["pqc_key_exchange_verified"])
        self.assertEqual(ssh["negotiated_key_exchange"], "X25519MLKEM768")
        self.assertEqual(ssh["signature_algorithm"], "EdDSA")

        weak_tls = inspect_handshake(
            "openssl-sclient",
            b"CONNECTED(00000003) secret.internal.corp\nProtocol  : TLSv1.0\nCipher    : DES-CBC3-SHA\nServer Temp Key: X25519\nPeer signature type: RSA\nServer public key is 1024 bit\n",
        )
        self.assertFalse(weak_tls["pqc_key_exchange_verified"])
        self.assertEqual(weak_tls["key_exchange_posture"], "classical-only")
        self.assertEqual(weak_tls["signature_posture"], "classically-weak")
        self.assertIn("legacy-protocol:TLSv1.0", weak_tls["warnings"])
        self.assertIn("short-rsa-key", weak_tls["warnings"])
        self.assertNotIn("secret.internal.corp", json.dumps(weak_tls))

        testssl_doc = json.dumps([
            {"id": "TLS1_3", "finding": "offered (OK)"},
            {"id": "TLS1", "finding": "offered (deprecated)"},
            {"id": "negotiated_group", "finding": "X25519MLKEM768"},
            {"id": "cert_signatureAlgorithm", "finding": "SHA256 with RSA"},
            {"id": "cert_keySize", "finding": "RSA 2048 bits"},
        ]).encode()
        testssl = inspect_handshake("testssl-json", testssl_doc)
        self.assertTrue(testssl["pqc_key_exchange_verified"])
        self.assertIn("legacy-protocol:tls1", testssl["warnings"])

    def test_x509_pem_oids_rsa_bits_horizons_and_no_subject_leak(self):
        rsa_2036 = _synthetic_cert_pem(
            "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1",
            "20260101000000Z", "20360601000000Z", rsa_bits=2048,
        )
        rsa_weak = _synthetic_cert_pem(
            "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.1",
            "20260101000000Z", "20280101000000Z", rsa_bits=1024,
        )
        mldsa_2040 = _synthetic_cert_pem(
            "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18",
            "20260101000000Z", "20400101000000Z",
        )
        report = inspect_x509_pem(rsa_2036 + rsa_weak + mldsa_2040, "certs/bundle.pem")
        self.assertEqual(report["certificate_count"], 3)
        self.assertNotIn("SECRET_CN_NEVER_ECHO", json.dumps(report))

        c0, c1, c2 = report["certificates"]
        self.assertEqual((c0["public_key_algorithm"], c0["key_bits"], c0["pqc_status"]), ("RSA", 2048, "quantum-vulnerable"))
        self.assertTrue(c0["valid_past_2035"])
        self.assertIn("quantum-vulnerable-valid-past-2035-nist-ir-8547", c0["warnings"])

        self.assertEqual((c1["signature_algorithm"], c1["key_bits"], c1["pqc_status"]), ("RSA-SHA1", 1024, "classically-weak"))

        self.assertEqual((c2["signature_algorithm"], c2["public_key_algorithm"], c2["pqc_status"]),
                         ("ML-DSA-65", "ML-DSA-65", "post-quantum"))
        self.assertEqual(c2["warnings"], [])

    def test_cli_pqc_subcommands(self):
        res_cbom = subprocess.run(
            [sys.executable, "-m", "open_security_agent", "crypto-inventory", "--scope", "examples/crypto", "--format", "cbom"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        cbom = json.loads(res_cbom.stdout)
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertGreater(len(cbom["components"]), 0)

        res_hs = subprocess.run(
            [sys.executable, "-m", "open_security_agent", "handshake-evidence", "openssl-sclient",
             "tls-handshake.txt", "--scope", "examples/crypto"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertTrue(json.loads(res_hs.stdout)["pqc_key_exchange_verified"])


if __name__ == "__main__":
    unittest.main()
