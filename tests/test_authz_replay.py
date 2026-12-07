"""Differential loopback authorization replay, expanded route/taint edges, and benchmark parity."""
import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from open_security_agent import authz_replay, route_audit, taint_slice

ROOT = Path(__file__).resolve().parents[1]


class _LocalApp(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _reply(self, status, ctype, text):
        raw = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if self.path == "/api/export":
            self._reply(200, "application/json", '{"secret_rows": 12}')
        elif self.path == "/api/docs/doc-1":
            if not auth:
                self._reply(401, "application/json", '{"error":"unauth"}')
            else:
                self._reply(200, "application/json", '{"id":"doc-1","secret":"NEVER_ECHO_BODY"}')
        elif self.path == "/api/vault/v-1":
            if auth == "Bearer token-owner-secret":
                self._reply(200, "application/json", '{"id":"v-1"}')
            elif not auth:
                self._reply(401, "application/json", '{"error":"unauth"}')
            else:
                self._reply(403, "application/json", '{"error":"forbidden"}')
        elif self.path == "/ui/account":
            if auth == "Bearer token-owner-secret":
                self._reply(200, "application/json", '{"account":"a"}')
            else:
                self._reply(200, "text/html", "<html><body>SPA shell</body></html>")
        else:
            self._reply(500, "application/json", '{"error":"failed"}')


class AuthzReplayTest(unittest.TestCase):
    def test_live_loopback_detects_unauth_and_bola_without_leaking_tokens_or_bodies(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _LocalApp)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            spec = {
                "schema": authz_replay.SPEC_SCHEMA,
                "base_url": f"http://127.0.0.1:{port}",
                "principals": {
                    "owner": {"header": "Authorization", "env": "TEST_OWNER_AUTH"},
                    "peer": {"header": "Authorization", "env": "TEST_PEER_AUTH"},
                },
                "cases": [
                    {"id": "open-export", "method": "GET", "path": "/api/export",
                     "owner": "owner", "denied": ["anonymous", "peer"]},
                    {"id": "shared-doc-bola", "method": "GET", "path": "/api/docs/doc-1",
                     "owner": "owner", "denied": ["anonymous", "peer"]},
                    {"id": "enforced-vault", "method": "GET", "path": "/api/vault/v-1",
                     "owner": "owner", "denied": ["anonymous", "peer"]},
                    {"id": "spa-html-shell", "method": "GET", "path": "/ui/account",
                     "owner": "owner", "denied": ["anonymous"]},
                    {"id": "broken-owner", "method": "GET", "path": "/api/missing",
                     "owner": "owner", "denied": ["anonymous"]},
                ],
            }
            env = {
                "TEST_OWNER_AUTH": "Bearer token-owner-secret",
                "TEST_PEER_AUTH": "Bearer token-peer-secret",
            }
            report = authz_replay.run_spec(json.dumps(spec).encode("utf-8"), environ=env)
        finally:
            server.shutdown()
            server.server_close()

        by_id = {c["id"]: c["verdict"] for c in report["cases"]}
        self.assertEqual(by_id["open-export"], "unauthenticated-access")
        self.assertEqual(by_id["shared-doc-bola"], "cross-principal-access")
        self.assertEqual(by_id["enforced-vault"], "enforced")
        self.assertEqual(by_id["spa-html-shell"], "review-html-fallback")
        self.assertEqual(by_id["broken-owner"], "inconclusive-owner-not-2xx")
        serialized = json.dumps(report)
        self.assertNotIn("token-owner-secret", serialized)
        self.assertNotIn("token-peer-secret", serialized)
        self.assertNotIn("NEVER_ECHO_BODY", serialized)

    def test_refuses_non_loopback_metadata_and_inline_secrets(self):
        non_loopback = {
            "schema": authz_replay.SPEC_SCHEMA,
            "base_url": "http://198.51.100.10:8080",
            "principals": {"owner": {"header": "Authorization", "env": "A"}},
            "cases": [{"id": "c1", "method": "GET", "path": "/x", "owner": "owner"}],
        }
        with self.assertRaisesRegex(ValueError, "loopback"):
            authz_replay.run_spec(json.dumps(non_loopback).encode("utf-8"), environ={"A": "Bearer x"})

        metadata = dict(non_loopback, base_url="http://169.254.169.254")
        with self.assertRaisesRegex(ValueError, "link-local|metadata"):
            authz_replay.run_spec(json.dumps(metadata).encode("utf-8"),
                                  allow_host="169.254.169.254", environ={"A": "Bearer x"})

        inline_secret = {
            "schema": authz_replay.SPEC_SCHEMA,
            "base_url": "http://127.0.0.1:9",
            "principals": {"owner": {"header": "Authorization", "value": "Bearer bad"}},
            "cases": [{"id": "c1", "method": "GET", "path": "/x", "owner": "owner"}],
        }
        with self.assertRaisesRegex(ValueError, "header.*env"):
            authz_replay.run_spec(json.dumps(inline_secret).encode("utf-8"))

    def test_offline_capture_cli_roundtrip(self):
        digest = hashlib.sha256(b'{"id":1}').hexdigest()
        capture = {
            "schema": authz_replay.CAPTURE_SCHEMA,
            "cases": [{
                "id": "cap-1",
                "method": "DELETE",
                "path": "/api/items/1",
                "owner": "tenant-a",
                "owner_response": {"status": 200, "content_type": "application/json",
                                   "body_bytes": 8, "body_sha256": digest},
                "denied_responses": [
                    {"principal": "anonymous", "status": 401, "content_type": "application/json",
                     "body_bytes": 2, "body_sha256": hashlib.sha256(b"{}").hexdigest()},
                    {"principal": "tenant-b", "status": 200, "content_type": "application/json",
                     "body_bytes": 8, "body_sha256": digest},
                ],
            }],
        }
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "cap.json"
            p.write_text(json.dumps(capture), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "open_security_agent", "authz-replay", "--capture", "cap.json", "--scope", tmp],
                cwd=ROOT, capture_output=True, text=True, check=True,
            )
            out = json.loads(proc.stdout)
            self.assertEqual(out["finding_count"], 1)
            self.assertEqual(out["findings"][0]["verdict"], "cross-principal-access")


class RouteAndTaintCompletionTest(unittest.TestCase):
    def test_fastapi_router_dependencies_and_nextjs_siblings_and_codefixes_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "guarded_router.py").write_text(
                "from fastapi import APIRouter, Depends\n"
                "router = APIRouter(prefix='/billing', dependencies=[Depends(require_user)])\n"
                "@router.get('/{id}')\ndef get_bill(id: int): ...\n"
                "@router.delete('/{id}')\ndef del_bill(id: int): ...\n",
                encoding="utf-8",
            )
            (root / "app/api/notes").mkdir(parents=True)
            (root / "app/api/notes/route.ts").write_text(
                "export async function GET() { const s = await getServerSession(); return Response.json([]); }\n",
                encoding="utf-8",
            )
            (root / "app/api/notes/[id]").mkdir(parents=True)
            (root / "app/api/notes/[id]/route.ts").write_text(
                "export async function DELETE() { return Response.json({}); }\n",
                encoding="utf-8",
            )
            (root / "data/static/codefixes").mkdir(parents=True)
            (root / "data/static/codefixes/snippet.ts").write_text(
                "app.get('/api/x/:id', requireAuth, g);\napp.delete('/api/x/:id', d);\n",
                encoding="utf-8",
            )
            rep = route_audit.audit_routes(root)
            flagged = {(f["framework"], f["method"], f["path"]) for f in rep["findings"]}
            self.assertIn(("nextjs", "DELETE", "/api/notes/[id]"), flagged)
            self.assertFalse(any(f["path"].startswith("/billing") for f in rep["findings"]))
            self.assertFalse(any("codefixes" in f["file"] for f in rep["findings"]))

    def test_cross_file_js_taint_nosql_where_and_vm_sandbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "controller.ts").write_text(
                "import { queryOrders } from './service';\n"
                "app.post('/orders', (req, res) => {\n"
                "  const filter = req.body.filter;\n"
                "  queryOrders(filter);\n"
                "  const sandbox = { data: req.body.lines };\n"
                "  vm.runInNewContext('compute(data)', sandbox);\n"
                "});\n",
                encoding="utf-8",
            )
            (root / "service.ts").write_text(
                "export function queryOrders(userExpr: string) {\n"
                "  return db.orders.find({ $where: `this.code == '${userExpr}'` });\n"
                "}\n",
                encoding="utf-8",
            )
            rep = taint_slice.slice_repository(root)
            cats = {(f["category"], f["sink"]["path"], f["interprocedural"]) for f in rep["findings"]}
            self.assertIn(("nosql-injection", "service.ts", True), cats)
            self.assertIn(("code-injection", "controller.ts", False), cats)

    def test_committed_vuln_benchmark_matches(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "evaluation/vuln_benchmark.py"),
             "--check", str(ROOT / "evaluation/vuln-results.json")],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
