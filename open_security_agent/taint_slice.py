"""Light static source-to-sink slicing across functions in a scoped repository.

Python is read with the standard-library `ast` module. Untrusted values start at web request
accessors (Flask, Django, aiohttp, Starlette), at the parameters of route handlers, and at the
arguments of MCP or agent tools. They are followed through assignments, string building, and
calls into other functions defined in the repository, up to a bounded call depth, until they
reach a sensitive call: SQL execution, process execution, dynamic evaluation, unsafe
deserialization, outbound HTTP, file paths, or template rendering. A path that passes a known
sanitizer or a typed or schema-validated parameter is reported as sanitized, not dropped.

JavaScript and TypeScript are read structurally, one file at a time: values taken from
`req.body`, `req.query`, `req.params`, `req.headers` and `req.cookies` are followed through local
assignments into the same sink classes. Calls across files are not followed in JavaScript.

Nothing is executed and no source line is echoed. Each finding is a review candidate with a
source locator, a sink locator, and the chain of functions in between.
"""
import ast
import hashlib
import os
import re
from pathlib import Path

from . import crypto_inventory, finding
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/taint-slice@1"
MAX_FILES = 3000
MAX_BYTES = 512 * 1024
MAX_DEPTH = 4
MAX_WORK = 40000
MAX_FINDINGS = 500

CWE = {
    "sql-injection": "CWE-89", "command-injection": "CWE-78", "argument-injection": "CWE-88",
    "code-injection": "CWE-94", "unsafe-deserialization": "CWE-502", "ssrf": "CWE-918",
    "path-traversal": "CWE-22", "template-injection": "CWE-1336", "open-redirect": "CWE-601",
}

# ----------------------------------------------------------------------------- Python model

REQUEST_NAMES = frozenset({"request", "req", "self.request"})
REQUEST_ATTRS = frozenset({
    "args", "form", "values", "json", "data", "files", "cookies", "headers", "get_json", "query_params",
    "path_params", "GET", "POST", "body", "FILES", "COOKIES", "META", "query", "match_info", "post", "content",
    "query_string", "view_args", "stream",
})
ROUTE_DECORATORS = frozenset({"get", "post", "put", "delete", "patch", "route", "api_route", "websocket", "api_view"})
TOOL_DECORATORS = frozenset({"tool", "function_tool", "mcp_tool"})
SAFE_ANNOTATIONS = frozenset({"int", "float", "bool", "UUID", "uuid.UUID", "datetime", "date", "Decimal", "conint", "confloat"})
SANITIZERS = frozenset({
    "int", "float", "bool", "uuid.UUID", "UUID", "Decimal", "shlex.quote", "quote", "os.path.basename",
    "secure_filename", "werkzeug.utils.secure_filename", "html.escape", "escape", "markupsafe.escape",
    "bleach.clean", "re.escape", "urllib.parse.quote", "parse_obj", "model_validate", "validate", "clean",
    "sanitize", "normalize_path", "safe_join", "werkzeug.security.safe_join", "abs", "len", "hashlib.sha256",
})
# What each sanitizer neutralises. A name not listed here neutralises any category.
SANITIZER_COVERS = {
    "shlex.quote": {"command-injection", "argument-injection"}, "quote": {"command-injection", "argument-injection"},
    "os.path.basename": {"path-traversal"}, "secure_filename": {"path-traversal"},
    "werkzeug.utils.secure_filename": {"path-traversal"}, "safe_join": {"path-traversal"},
    "werkzeug.security.safe_join": {"path-traversal"}, "normalize_path": {"path-traversal"},
    "html.escape": {"template-injection"}, "escape": {"template-injection"}, "markupsafe.escape": {"template-injection"},
    "bleach.clean": {"template-injection"}, "re.escape": set(),
    "urllib.parse.quote": {"ssrf", "open-redirect", "path-traversal"},
}


def _covers(label, category):
    """True when the sanitizer recorded as `label` neutralises the sink category."""
    if label.startswith(("typed:", "schema:")):
        return True
    covers = SANITIZER_COVERS.get(label, SANITIZER_COVERS.get(label.rsplit(".", 1)[-1]))
    return True if covers is None else category in covers


PARAMETERIZED_SQL = frozenset({"execute", "executemany", "exec_driver_sql"})


def _qual(node):
    """Dotted name of a call target, or the last attribute when the receiver is not a simple chain."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_qual(node.func) + "()")
    else:
        parts.append("?")
    return ".".join(reversed(parts))


def _sink(call):
    """(category, argument nodes that matter) when the call is a sensitive operation, else None."""
    name = _qual(call.func)
    last = name.rsplit(".", 1)[-1]
    args = list(call.args)
    kw = {k.arg: k.value for k in call.keywords if k.arg}
    first = args[:1] or [kw[k] for k in ("sql", "statement", "query", "url", "args", "cmd", "path", "file", "source") if k in kw][:1]
    if last in PARAMETERIZED_SQL or name.endswith((".raw", ".extra")) or last in ("text", "RawSQL") and "sql" in name.lower():
        if last in PARAMETERIZED_SQL and (len(args) > 1 or "parameters" in kw or "params" in kw):
            return ("sql-injection", first, "parameterized")
        return ("sql-injection", first, None)
    if name in ("os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput"):
        return ("command-injection", first, None)
    if name.startswith("subprocess.") or name in ("Popen", "check_output", "check_call") or name.startswith("asyncio.create_subprocess"):
        shell = kw.get("shell")
        if (isinstance(shell, ast.Constant) and shell.value is True) or name.endswith("create_subprocess_shell"):
            return ("command-injection", first, None)
        if first and isinstance(first[0], (ast.List, ast.Tuple)):
            return ("argument-injection", list(first[0].elts[1:]) or first, None)
        return ("command-injection", first, None)
    if name in ("eval", "exec", "compile", "builtins.eval", "builtins.exec"):
        return ("code-injection", first, None)
    if name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads", "shelve.open", "jsonpickle.decode"):
        return ("unsafe-deserialization", first, None)
    if name in ("yaml.load", "yaml.load_all", "yaml.unsafe_load") and not any(
            "Safe" in _qual(v) for v in list(call.args[1:]) + list(kw.values())):
        return ("unsafe-deserialization", first, None)
    if (name.startswith(("requests.", "httpx.", "urllib.request.", "urllib3.", "aiohttp.")) and last in (
            "get", "post", "put", "delete", "patch", "head", "request", "urlopen", "Request", "stream")) or name in (
            "urlopen", "session.get", "session.post", "client.get", "client.post"):
        return ("ssrf", first, None)
    if name in ("open", "io.open", "send_file", "send_from_directory", "FileResponse", "os.remove", "os.unlink",
                "shutil.rmtree", "shutil.copy", "shutil.move", "os.rename", "Path", "pathlib.Path",
                "tarfile.open", "zipfile.ZipFile") or last in ("extractall", "write_text", "write_bytes", "read_text"):
        if last in ("write_text", "write_bytes", "read_text") and isinstance(call.func, ast.Attribute):
            return ("path-traversal", [call.func.value], None)
        return ("path-traversal", first, None)
    if name in ("render_template_string", "Template", "jinja2.Template", "Environment.from_string") or last == "from_string":
        return ("template-injection", first, None)
    if name in ("redirect", "HttpResponseRedirect", "RedirectResponse", "flask.redirect"):
        return ("open-redirect", first, None)
    return None


class Tag:
    __slots__ = ("origin", "sanitizers")

    def __init__(self, origin, sanitizers=()):
        self.origin = origin
        self.sanitizers = tuple(sanitizers)

    def sanitized(self, how):
        return Tag(self.origin, self.sanitizers + (how,))


def _merge(*tags):
    tags = [t for t in tags if t is not None]
    if not tags:
        return None
    unsanitized = [t for t in tags if not t.sanitizers]
    return unsanitized[0] if unsanitized else tags[0]


class _Index:
    """Functions defined in the repository, by simple name."""

    def __init__(self):
        self.functions = {}
        self.methods = {}

    def add(self, rel, tree):
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, []).append((rel, node))
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.methods.setdefault((node.name, item.name), []).append((rel, item))

    def candidates(self, func_node, last):
        """Functions a call may reach. `Class.method(...)` resolves to that class only."""
        if isinstance(func_node, ast.Attribute) and isinstance(func_node.value, ast.Name):
            owner = func_node.value.id
            if (owner, last) in self.methods:
                return self.methods[(owner, last)]
            if any(key[0] == owner for key in self.methods):
                return []  # a known class without that method: a base class or a library handles it
        return self.functions.get(last, [])


class _Analyzer:
    def __init__(self, index):
        self.index = index
        self.work = 0
        self.findings = {}
        self.truncated = False

    # --- entry points -------------------------------------------------------
    def entry(self, rel, func):
        env = {}
        kind = _entry_kind(func)
        if kind:
            params = [a for a in func.args.posonlyargs + func.args.args + func.args.kwonlyargs if a.arg not in ("self", "cls")]
            defaults = dict(zip([a.arg for a in (func.args.posonlyargs + func.args.args)][-len(func.args.defaults):] if func.args.defaults else [], func.args.defaults))
            defaults.update({a.arg: d for a, d in zip(func.args.kwonlyargs, func.args.kw_defaults) if d is not None})
            for param in params:
                default = defaults.get(param.arg)
                if default is not None and "Depends" in _qual(getattr(default, "func", default)):
                    continue
                annotation = ast.unparse(param.annotation) if param.annotation is not None else ""
                if annotation in ("Request", "HttpRequest", "web.Request", "Session", "AsyncSession", "BackgroundTasks", "Response"):
                    continue
                tag = Tag((rel, func.lineno, f"{kind}-parameter"))
                if annotation.split("[")[0] in SAFE_ANNOTATIONS:
                    tag = tag.sanitized(f"typed:{annotation}")
                elif annotation and annotation[:1].isupper() and annotation not in ("str", "Any", "Optional", "dict", "Dict", "list", "List"):
                    tag = tag.sanitized(f"schema:{annotation.split('[')[0]}")
                env[param.arg] = tag
        self.function(rel, func, env, depth=0, chain=(func.name,))

    # --- function body ------------------------------------------------------
    def function(self, rel, func, env, depth, chain):
        self.work += 1
        if self.work > MAX_WORK:
            self.truncated = True
            return None
        env = dict(env)
        returned = []
        for _ in range(2):  # a second pass lets loop-carried assignments reach earlier sinks
            for stmt in func.body:
                self.statement(rel, stmt, env, depth, chain, returned)
        return _merge(*returned)

    def statement(self, rel, stmt, env, depth, chain, returned):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(stmt, ast.Assign):
            tag = self.expr(rel, stmt.value, env, depth, chain)
            for target in stmt.targets:
                self.bind(target, tag, env)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            self.bind(stmt.target, self.expr(rel, stmt.value, env, depth, chain), env)
        elif isinstance(stmt, ast.AugAssign):
            tag = _merge(self.expr(rel, stmt.value, env, depth, chain), self.expr(rel, stmt.target, env, depth, chain))
            self.bind(stmt.target, tag, env)
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            returned.append(self.expr(rel, stmt.value, env, depth, chain))
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self.bind(stmt.target, self.expr(rel, stmt.iter, env, depth, chain), env)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                tag = self.expr(rel, item.context_expr, env, depth, chain)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, tag, env)
        elif isinstance(stmt, ast.Expr):
            self.expr(rel, stmt.value, env, depth, chain)
        elif isinstance(stmt, (ast.If, ast.While)):
            self.expr(rel, stmt.test, env, depth, chain)
        for field in ("body", "orelse", "finalbody", "handlers"):
            for child in getattr(stmt, field, []) or []:
                if isinstance(child, ast.ExceptHandler):
                    for inner in child.body:
                        self.statement(rel, inner, env, depth, chain, returned)
                else:
                    self.statement(rel, child, env, depth, chain, returned)
        if isinstance(stmt, ast.Match):
            for case in stmt.cases:
                for inner in case.body:
                    self.statement(rel, inner, env, depth, chain, returned)

    def bind(self, target, tag, env):
        if isinstance(target, ast.Name):
            if tag is None:
                env.pop(target.id, None)
            else:
                env[target.id] = tag
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.bind(element, tag, env)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, tag, env)
        elif isinstance(target, (ast.Attribute, ast.Subscript)) and tag is not None:
            key = ast.unparse(target)
            env[key] = tag
            base = target.value
            while isinstance(base, (ast.Attribute, ast.Subscript)):
                base = base.value
            if isinstance(base, ast.Name) and base.id not in env:
                env[base.id] = tag  # a container that now holds untrusted data

    # --- expressions --------------------------------------------------------
    def expr(self, rel, node, env, depth, chain):
        if node is None or isinstance(node, ast.Constant):
            return None
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            if _is_request_access(node):
                return Tag((rel, node.lineno, "request"))
            key = ast.unparse(node)
            if key in env:
                return env[key]
            inner = self.expr(rel, node.value, env, depth, chain)
            if isinstance(node, ast.Subscript):
                self.expr(rel, node.slice, env, depth, chain)
            return inner
        if isinstance(node, ast.Call):
            return self.call(rel, node, env, depth, chain)
        if isinstance(node, (ast.BinOp,)):
            return _merge(self.expr(rel, node.left, env, depth, chain), self.expr(rel, node.right, env, depth, chain))
        if isinstance(node, ast.BoolOp):
            return _merge(*(self.expr(rel, v, env, depth, chain) for v in node.values))
        if isinstance(node, ast.JoinedStr):
            return _merge(*(self.expr(rel, v, env, depth, chain) for v in node.values))
        if isinstance(node, ast.FormattedValue):
            return self.expr(rel, node.value, env, depth, chain)
        if isinstance(node, ast.IfExp):
            self.expr(rel, node.test, env, depth, chain)
            return _merge(self.expr(rel, node.body, env, depth, chain), self.expr(rel, node.orelse, env, depth, chain))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return _merge(*(self.expr(rel, e, env, depth, chain) for e in node.elts))
        if isinstance(node, ast.Dict):
            return _merge(*(self.expr(rel, v, env, depth, chain) for v in node.values if v is not None))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            inner = dict(env)
            for gen in node.generators:
                self.bind(gen.target, self.expr(rel, gen.iter, inner, depth, chain), inner)
            return self.expr(rel, node.elt, inner, depth, chain)
        if isinstance(node, ast.DictComp):
            inner = dict(env)
            for gen in node.generators:
                self.bind(gen.target, self.expr(rel, gen.iter, inner, depth, chain), inner)
            return _merge(self.expr(rel, node.key, inner, depth, chain), self.expr(rel, node.value, inner, depth, chain))
        if isinstance(node, (ast.Await, ast.Starred, ast.UnaryOp)):
            return self.expr(rel, getattr(node, "value", None) or getattr(node, "operand", None), env, depth, chain)
        if isinstance(node, ast.Compare):
            self.expr(rel, node.left, env, depth, chain)
            return None
        if isinstance(node, ast.NamedExpr):
            tag = self.expr(rel, node.value, env, depth, chain)
            self.bind(node.target, tag, env)
            return tag
        return None

    def call(self, rel, node, env, depth, chain):
        name = _qual(node.func)
        if _is_request_access(node.func) or name.endswith(("request.get_json", "request.json", "request.body", "request.form", "request.post", "request.text", "request.read")):
            return Tag((rel, node.lineno, "request"))
        arg_tags = [self.expr(rel, a, env, depth, chain) for a in node.args]
        kw_tags = {k.arg: self.expr(rel, k.value, env, depth, chain) for k in node.keywords}
        receiver = self.expr(rel, node.func.value, env, depth, chain) if isinstance(node.func, ast.Attribute) else None

        sink = _sink(node)
        if sink:
            category, nodes, safety = sink
            for arg in nodes:
                tag = self.expr(rel, arg, env, depth, chain)
                if tag is not None and safety != "parameterized":
                    self.record(tag, category, rel, node.lineno, chain)

        last = name.rsplit(".", 1)[-1]
        if name in SANITIZERS or last in SANITIZERS or last.startswith(("validate", "sanitize", "clean_", "escape")):
            merged = _merge(receiver, *arg_tags, *kw_tags.values())
            return merged.sanitized(name) if merged is not None else None

        callee = None if isinstance(node.func, ast.Attribute) and not isinstance(node.func.value, ast.Name) else last
        targets = self.index.candidates(node.func, callee) if callee else []
        if targets and depth < MAX_DEPTH and (any(arg_tags) or any(kw_tags.values())):
            results = []
            for callee_rel, func in targets[:4]:
                params = [a.arg for a in func.args.posonlyargs + func.args.args]
                if params and params[0] in ("self", "cls") and isinstance(node.func, ast.Attribute):
                    params = params[1:]
                inner = {}
                for param, tag in zip(params, arg_tags):
                    if tag is not None:
                        inner[param] = tag
                for key, tag in kw_tags.items():
                    if key and tag is not None:
                        inner[key] = tag
                if inner and func.name not in chain:
                    results.append(self.function(callee_rel, func, inner, depth + 1, chain + (func.name,)))
            return _merge(*results)
        # Library call or method on untrusted data: the result is treated as derived from its inputs.
        return _merge(receiver, *arg_tags, *kw_tags.values())

    def record(self, tag, category, rel, line, chain):
        source_rel, source_line, source_kind = tag.origin
        key = (source_rel, source_line, rel, line, category)
        if key in self.findings or len(self.findings) >= MAX_FINDINGS:
            return
        effective = sorted({label for label in tag.sanitizers if _covers(label, category)})
        self.findings[key] = {
            "category": category,
            "cwe": CWE[category],
            "severity": "review" if effective else ("high" if category != "argument-injection" else "medium"),
            "sanitized": bool(effective),
            "sanitizers": effective[:5],
            "source": {"path": source_rel, "line": source_line, "kind": source_kind},
            "sink": {"path": rel, "line": line},
            "chain": list(chain),
            "interprocedural": len(chain) > 1,
        }


def _entry_kind(func):
    for deco in func.decorator_list:
        target = deco.func if isinstance(deco, ast.Call) else deco
        name = _qual(target).rsplit(".", 1)[-1].lower()
        if name in ROUTE_DECORATORS:
            return "route"
        if name in TOOL_DECORATORS:
            return "tool"
    return None


def _is_request_access(node):
    """True for request.args, request.GET["x"], request.json, req.query_params, self.request.POST, ..."""
    while isinstance(node, ast.Subscript):
        node = node.value
    if isinstance(node, ast.Call):
        node = node.func
    if not isinstance(node, ast.Attribute):
        return False
    chain = []
    cursor = node
    while isinstance(cursor, ast.Attribute):
        chain.append(cursor.attr)
        cursor = cursor.value
    base = cursor.id if isinstance(cursor, ast.Name) else None
    if base is None:
        return False
    chain.reverse()
    names = [base] + chain
    for position in range(len(names) - 1):
        owner = ".".join(names[:position + 1])
        if (owner in REQUEST_NAMES or names[position] in ("request", "req")) and names[position + 1] in REQUEST_ATTRS:
            return True
    return False


# ----------------------------------------------------------------------------- JavaScript model

JS_SOURCE = re.compile(r"\b(?:req|request|ctx\.request|ctx)\.(?:body|query|params|headers|cookies|files|file)\b(?:\.[A-Za-z_$][\w$]*|\[[^\]]{1,80}\])*")
JS_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+(?:(?P<name>[A-Za-z_$][\w$]*)|\{(?P<names>[^}]{1,300})\})"
    r"(?:\s*:\s*[^=;\n]{1,80})?\s*=(?!=)\s*(?P<value>[^;\n]{1,400})")
JS_SINKS = (
    ("sql-injection", re.compile(r"\b(?:sequelize|db|knex|connection|pool|client|models\.sequelize)\.(?:query|raw|execute)\s*\(|\.\$queryRawUnsafe\s*\(|\.\$executeRawUnsafe\s*\(")),
    ("command-injection", re.compile(r"\b(?:child_process\.)?(?:exec|execSync)\s*\(")),
    ("code-injection", re.compile(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runInNewContext|runInThisContext|runInContext)\s*\(")),
    ("path-traversal", re.compile(r"\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync|readdir)\s*\(|\bres\.(?:sendFile|download)\s*\(")),
    ("ssrf", re.compile(r"\b(?:axios(?:\.(?:get|post|put|request))?|fetch|got|needle|request(?:\.get|\.post)?|http\.get|https\.get)\s*\(")),
    ("open-redirect", re.compile(r"\bres\.redirect\s*\(")),
    ("unsafe-deserialization", re.compile(r"\b(?:serialize\.unserialize|node-serialize|yaml\.load)\s*\(")),
    ("template-injection", re.compile(r"\b(?:ejs\.render|pug\.render|handlebars\.compile|_\.template)\s*\(")),
)
JS_SANITIZER = re.compile(r"\b(?:parseInt|parseFloat|Number|Boolean|encodeURIComponent|escape|validator\.\w+|sanitize\w*|xss|DOMPurify\.sanitize|path\.basename|uuidValidate|Joi\.|z\.|zod)\b")
JS_PARAMETERIZED = re.compile(r"\b(?:replacements|bind)\s*:")


def _balanced_args(text, open_pos):
    depth, i, quote = 0, open_pos, None
    while i < len(text) and i < open_pos + 6000:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            elif quote == "`" and ch == "$" and text[i + 1:i + 2] == "{":
                pass
        elif ch in "'\"`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
        i += 1
    return None


def _js_findings(text, rel):
    tainted = {}
    for match in JS_ASSIGN.finditer(text):
        value = match["value"]
        line = text.count("\n", 0, match.start()) + 1
        source = JS_SOURCE.search(value)
        derived = None if source else next((n for n in tainted if re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", value)), None)
        if not (source or derived):
            continue
        sanitized = bool(JS_SANITIZER.search(value))
        names = [match["name"]] if match["name"] else [
            part.split(":")[-1].split("=")[0].strip() for part in match["names"].split(",")]
        for name in names:
            if name and re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                origin = (line, "request") if source else tainted[derived][0]
                tainted[name] = (origin, sanitized or (tainted[derived][1] if derived else False), line)
    results = []
    for category, pattern in JS_SINKS:
        for match in pattern.finditer(text):
            args = _balanced_args(text, match.end() - 1)
            if args is None:
                continue
            line = text.count("\n", 0, match.start()) + 1
            first = args.split(",")[0] if category != "sql-injection" else args
            if category == "sql-injection" and JS_PARAMETERIZED.search(args):
                continue
            direct = JS_SOURCE.search(first)
            hit = None
            if direct:
                hit = ((line, "request"), bool(JS_SANITIZER.search(first)))
            else:
                for name, (origin, sanitized, defined) in tainted.items():
                    if defined <= line and re.search(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", first):
                        hit = (origin, sanitized or bool(JS_SANITIZER.search(first)))
                        break
            if hit is None:
                continue
            (source_line, kind), sanitized = hit
            if category == "sql-injection" and not re.search(r"`[^`]*\$\{|['\"]\s*\+|\+\s*['\"]|\.concat\(", args):
                continue  # a lone variable passed to query() without string building is left to review elsewhere
            results.append({
                "category": category,
                "cwe": CWE[category],
                "severity": "review" if sanitized else "high",
                "sanitized": sanitized,
                "sanitizers": [],
                "source": {"path": rel, "line": source_line, "kind": kind},
                "sink": {"path": rel, "line": line},
                "chain": [],
                "interprocedural": False,
            })
    return results


# ----------------------------------------------------------------------------- driver

def slice_repository(scope, *, max_files=MAX_FILES):
    """Report source-to-sink flows in a scoped repository without executing it."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    index = _Index()
    python_files, js_findings, entries = [], [], []
    files_scanned = 0
    skipped = {"symlink": 0, "too-large": 0, "binary": 0, "test-or-doc": 0, "generated-or-data": 0,
               "syntax-error": 0, "limit-reached": 0}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            path = current_path / filename
            suffix = path.suffix.lower()
            if suffix not in (".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
                continue
            if is_link(path):
                skipped["symlink"] += 1
                continue
            rel = finding.relative_location(path.relative_to(root).as_posix())
            if rel is None:
                continue
            surface = crypto_inventory.classify_surface(rel)
            if surface in ("test-or-doc", "generated-or-data"):
                skipped[surface] += 1
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["too-large"] += 1
                continue
            if b"\x00" in raw:
                skipped["binary"] += 1
                continue
            files_scanned += 1
            entries.append(f"{rel}:{hashlib.sha256(raw).hexdigest()}")
            text = raw.decode("utf-8", "replace")
            if suffix == ".py":
                try:
                    tree = ast.parse(text)
                except (SyntaxError, ValueError, RecursionError):
                    skipped["syntax-error"] += 1
                    continue
                index.add(rel, tree)
                python_files.append((rel, tree))
            else:
                js_findings.extend(_js_findings(text, rel))
    analyzer = _Analyzer(index)
    for rel, tree in python_files:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                analyzer.entry(rel, node)
                if analyzer.truncated:
                    break
        if analyzer.truncated:
            break
        for stmt in tree.body:  # module-level code, for scripts that read request-like input at import time
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                analyzer.statement(rel, stmt, {}, 0, ("<module>",), [])
    findings = list(analyzer.findings.values()) + js_findings[:MAX_FINDINGS]
    findings.sort(key=lambda f: (f["sanitized"], f["severity"] != "high", f["sink"]["path"], f["sink"]["line"]))
    by_category = {}
    for item in findings:
        by_category[item["category"]] = by_category.get(item["category"], 0) + 1
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest(),
        "complete": not (skipped["limit-reached"] or analyzer.truncated),
        "analysis_budget_exhausted": analyzer.truncated,
        "files_scanned": files_scanned,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "functions_indexed": sum(len(v) for v in index.functions.values()),
        "finding_count": len(findings),
        "unsanitized_count": sum(1 for f in findings if not f["sanitized"]),
        "interprocedural_count": sum(1 for f in findings if f["interprocedural"]),
        "by_category": dict(sorted(by_category.items())),
        "findings": findings,
        "basis": "Static source-to-sink slicing. Python: ast, assignments, string building and calls into "
                 "repository functions up to depth 4; JavaScript/TypeScript: one file at a time. Dynamic "
                 "dispatch, reflection, framework magic and cross-file JavaScript calls are not followed, so "
                 "absence of a finding is not proof of safety. Each finding is a review candidate.",
    }
