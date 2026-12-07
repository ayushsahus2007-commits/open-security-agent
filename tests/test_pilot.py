import json
import unittest
from unittest.mock import patch

from open_security_agent import assess, public_response
from test_reports import VULNERABLE, tree


class PilotTests(unittest.TestCase):
    def test_missing_evidence_never_earns_fix_credit(self):
        with tree(VULNERABLE) as root:
            before = assess.assess(root, name="pilot")
        for overrides in ({"files": {}}, {"complete": False}, {"target": {"name": "other"}},
                          {"tool_version": "other"}, {"analyzers": []}):
            after = dict(before, findings=[], files=dict.fromkeys(before["files"], "different"))
            after.update(overrides)
            result = assess.compare(before, after)
            self.assertEqual(result["counts"]["fixed"], 0)
            self.assertEqual(len(result["fixed_unverified"]), len(before["findings"]))
            if result["warnings"]:
                self.assertIsNone(result["fix_rate"])

    def test_artifact_redaction_and_report_only(self):
        sample = {"status":200, "headers":[["Content-Security-Policy-Report-Only","frame-ancestors 'none'"],
                                           ["Set-Cookie","customer=private; Secure; HttpOnly; SameSite=Lax"]]}
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            result = public_response.offline(json.dumps(sample).encode())
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(result["requests"], 0)
        self.assertEqual(result["framing"], "not-observed")
        self.assertTrue(all(result["cookie_attributes"][0].values()))

    def test_mixed_public_private_dns_denied_before_connection(self):
        with patch("socket.getaddrinfo", return_value=[(2,1,6,"",(ip,443)) for ip in ("1.1.1.1","127.0.0.1")]), \
             patch("socket.socket", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                public_response.observe("example.org")

    def test_redirect_stops_without_contacting_second_origin(self):
        from unittest.mock import MagicMock
        ctx = MagicMock()
        tls = ctx.wrap_socket.return_value.__enter__.return_value
        tls.recv.return_value = (b"HTTP/1.1 302 Found\r\nLocation: https://other.example/secret\r\n"
                                 b"Set-Cookie: tenant=private; Secure\r\n\r\n")
        tls.version.return_value = "TLSv1.3"
        with patch("socket.getaddrinfo", return_value=[(2,1,6,"",("1.1.1.1",443))]) as resolve, \
             patch("socket.socket") as create, patch("ssl.create_default_context", return_value=ctx):
            result = public_response.observe("example.org")
        resolve.assert_called_once()
        sock = create.return_value.__enter__.return_value
        sock.connect.assert_called_once_with(("1.1.1.1",443))
        ctx.wrap_socket.assert_called_once_with(sock, server_hostname="example.org")
        tls.sendall.assert_called_once()
        self.assertEqual(result["redirect"], "outside-scope")
        self.assertFalse(result["followed_redirect"])
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("/secret", json.dumps(result))

    def test_phase_summary_shares_evidence_without_double_counting(self):
        from pathlib import Path
        from open_security_agent import assessment
        examples = Path(__file__).resolve().parents[1] / "examples"
        inventory = json.loads((examples / "assessment-inventory.json").read_bytes())
        inventories = [json.dumps(dict(inventory, mode=mode)).encode() for mode in assessment.MODES]
        result = assessment.phase_summary(inventories, [(examples / "assessment-artifact.json").read_bytes()])
        self.assertEqual(result["reference_coverage"], {"numerator": 1, "denominator": 3, "percent": 33.3})
        self.assertEqual(len(result["controls"]["invoice-ownership"]["references"]), 1)
        self.assertEqual(result["missing_phases"], [])
        self.assertEqual(assessment.phase_summary(inventories, [])["reference_coverage"]["numerator"], 0)
        with self.assertRaises(ValueError):
            assessment.phase_summary([inventories[0], inventories[0]], [])
        mismatched = dict(inventory, revision="other", mode="white-box")
        with self.assertRaises(ValueError):
            assessment.phase_summary([inventories[0], json.dumps(mismatched).encode()], [])
