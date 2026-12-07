"""Route-table extraction and neighbour-difference access-control auditing."""
import tempfile
import unittest
from pathlib import Path

from open_security_agent import route_audit


def audit(files):
    with tempfile.TemporaryDirectory() as temp:
        for rel, body in files.items():
            path = Path(temp) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return route_audit.audit_routes(temp)


def signals(report):
    return {(f["method"], f["path"], f["severity"]) for f in report["findings"]}


class RouteTableTest(unittest.TestCase):
    def test_python_frameworks_are_read_with_ast(self):
        report = audit({"api.py": (
            "from fastapi import FastAPI, Depends\n"
            "from .auth import current_user\n"
            "app = FastAPI()\n"
            "@app.get('/items/{item_id}')\n"
            "def read(item_id: int, user=Depends(current_user)): ...\n"
            "@app.put('/items/{item_id}')\n"
            "def update(item_id: int): ...\n"
            "@app.route('/legacy', methods=['DELETE'])\n"
            "def legacy(): ...\n"
        )})
        self.assertEqual(report["by_framework"].get("python"), 3)
        # The guarded GET makes the unguarded PUT on the same resource a high-confidence finding.
        self.assertIn(("PUT", "/items/{item_id}", "high"), signals(report))
        # @app.route with an explicit method is recognised, not dropped.
        self.assertTrue(any(r["method"] == "DELETE" and r["path"] == "/legacy" for r in report["routes"]))

    def test_flask_blueprint_decorator_guard(self):
        report = audit({"bp.py": (
            "from flask import Blueprint\n"
            "from .auth import login_required\n"
            "bp = Blueprint('api', __name__)\n"
            "@bp.route('/orders/<int:oid>', methods=['GET'])\n"
            "@login_required\n"
            "def get_order(oid): ...\n"
            "@bp.route('/orders/<int:oid>', methods=['DELETE'])\n"
            "def delete_order(oid): ...\n"
        )})
        self.assertIn(("DELETE", "/orders/<int:oid>", "high"), signals(report))


class ExpressTest(unittest.TestCase):
    def test_middleware_guard_and_neighbour_gap(self):
        report = audit({"routes.js": (
            "const app = require('express')();\n"
            "const security = require('./security');\n"
            "app.get('/api/users/:id', security.isAuthorized(), getUser);\n"
            "app.put('/api/users/:id', updateUser);\n"
        )})
        self.assertIn(("PUT", "/api/users/:id", "high"), signals(report))

    def test_blanket_app_use_downgrades_to_low(self):
        report = audit({"routes.js": (
            "const app = require('express')();\n"
            "app.use(requireAuth);\n"
            "app.get('/api/users/:id', getUser);\n"
            "app.delete('/api/users/:id', deleteUser);\n"
        )})
        severities = {f["severity"] for f in report["findings"] if f["path"] == "/api/users/:id"}
        self.assertTrue(severities <= {"low"}, report["findings"])


class PrecisionTest(unittest.TestCase):
    def test_public_endpoints_are_not_flagged(self):
        report = audit({"routes.js": (
            "const app = require('express')();\n"
            "const security = require('./security');\n"
            "app.get('/api/users/:id', security.isAuthorized(), getUser);\n"
            "app.post('/api/users/login', doLogin);\n"
            "app.post('/api/users/register', doRegister);\n"
        )})
        flagged = {f["path"] for f in report["findings"]}
        self.assertNotIn("/api/users/login", flagged)
        self.assertNotIn("/api/users/register", flagged)
        self.assertGreaterEqual(report["public_by_convention_skipped"], 2)

    def test_no_sibling_guard_means_no_finding(self):
        report = audit({"routes.py": (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.get('/a/{id}')\n"
            "def a(id: int): ...\n"
            "@app.post('/b')\n"
            "def b(): ...\n"
        )})
        self.assertEqual(report["findings"], [])

    def test_nest_class_guard_covers_methods(self):
        report = audit({"cats.controller.ts": (
            "@Controller('cats')\n"
            "@UseGuards(AuthGuard)\n"
            "export class CatsController {\n"
            "  @Get(':id') findOne() {}\n"
            "  @Delete(':id') remove() {}\n"
            "}\n"
        )})
        self.assertEqual([f for f in report["findings"] if f["framework"] == "nestjs"], [])


class RobustnessTest(unittest.TestCase):
    def test_syntax_error_is_counted_not_raised(self):
        report = audit({"broken.py": "def (:\n", "ok.js": "const app=require('express')()\napp.get('/x/:id',h)\n"})
        self.assertEqual(report["files_skipped"].get("syntax-error"), 1)

    def test_scope_must_be_a_real_directory(self):
        with self.assertRaises(ValueError):
            route_audit.audit_routes(Path(__file__))


if __name__ == "__main__":
    unittest.main()
