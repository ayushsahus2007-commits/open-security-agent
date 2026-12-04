import json
import unittest

from open_security_agent.aws import triage_aws


class AccessAnalyzerTest(unittest.TestCase):
    def test_visibility_and_pagination(self):
        raw = b'{"findings":[{"id":"demo","resourceType":"AWS::S3::Bucket","status":"ACTIVE","isPublic":false,"resource":"private","principal":{"AWS":"secret"}}],"NextToken":"opaque"}'
        result = triage_aws(raw)
        self.assertEqual(result["pagination"], "more-records-indicated")
        item = result["candidates"][0]
        self.assertFalse(item["reported_public"])
        self.assertEqual(item["review_state"], "needs-review")
        self.assertNotIn("private", str(result))
        self.assertNotIn("opaque", str(result))
        self.assertNotIn("secret", str(result))

    def test_history_and_unknown_visibility(self):
        raw = b'{"findings":[{"id":"demo","resourceType":"AWS::IAM::Role","status":"ARCHIVED"}]}'
        item = triage_aws(raw)["candidates"][0]
        self.assertIsNone(item["reported_public"])
        self.assertEqual(item["review_state"], "historical")

    def test_malformed_and_duplicates(self):
        finding = {"id":"demo", "resourceType":"AWS::IAM::Role", "status":"ACTIVE"}
        for data in ({"findings":[finding,finding]}, {"findings":[{**finding,"status":[]}]},
                     {"findings":[{**finding,"isPublic":"false"}]}, {"findings":{}}, {}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                triage_aws(json.dumps(data).encode())
