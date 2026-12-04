import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from open_security_agent.catalog import ROOT
from tools.browser_review import MAX_BYTES, inspect, retrieve


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        payload=b"<form></form>" if self.path!="/large" else b"x"*(MAX_BYTES+1)
        self.send_response(302 if self.path=="/redirect" else 200)
        self.send_header("Content-Type","text/plain" if self.path=="/plain" else "text/html; charset=utf-8")
        if self.path=="/redirect":
            self.send_header("Location","http://example.invalid/")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class BrowserInputTest(unittest.TestCase):
    def test_scope(self):
        for url in ("file:///tmp/a", "http://example.invalid/", "http://user@127.0.0.1/",
                    "http://127.0.0.1/?token=a", "https://127.0.0.1/","http://localhost/"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                retrieve(url)

    def test_loopback_fetch_contract(self):
        with HTTPServer(("127.0.0.1",0),Handler) as server:
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            try:
                url=f"http://127.0.0.1:{server.server_port}"
                self.assertEqual(retrieve(url),(b"<form></form>","utf-8"))
                for suffix in ("/redirect","/large","/plain"):
                    with self.subTest(suffix=suffix),self.assertRaises(ValueError):
                        retrieve(url+suffix)
            finally:
                server.shutdown()
                worker.join()


@unittest.skipUnless(os.environ.get("OPEN_SECURITY_AGENT_TEST_BROWSER")=="1","enable with OPEN_SECURITY_AGENT_TEST_BROWSER=1 and installed Chromium")
class BrowserEngineTest(unittest.TestCase):
    def test_form_before_after(self):
        for stage,expected in (("before",True),("after",False)):
            result=inspect((ROOT/"examples"/stage/"sessions.html").read_bytes())
            self.assertEqual(result["forms"][0]["review_query_submission"],expected)

    def test_overrides_associated_controls_and_redaction(self):
        sample=b'<form id="f" method="post"><input name="method"><input name="elements"></form><input form="f" type="password" name="p" value="private-sentinel"><button form="f" formmethod="get"></button>'
        report=inspect(sample)
        self.assertTrue(report["forms"][0]["review_query_submission"])
        self.assertNotIn("private-sentinel",json.dumps(report))

    def test_disabled_control(self):
        sample=b'<form><fieldset disabled><input name="pass" type="password"></fieldset></form>'
        self.assertFalse(inspect(sample)["forms"][0]["named_password"])
