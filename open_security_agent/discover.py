"""Deterministic Phase 0 repository discovery, entry-point/sink mapping, and hypothesis tree generator.

Reads bounded text files inside a declared scope without executing target code or echoing
raw source lines. Emits canonical stack labels, relative file/line locators, a prioritized
hypothesis task tree, and an optional assessment-input@1 inventory.
"""
import hashlib
import os
import re
from pathlib import Path

from . import assessment, coverage, crypto_inventory, finding
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/discovery@1"
MAX_FILES = 3000
MAX_BYTES = 512 * 1024
MAX_LINE = 4000
MAX_ITEMS = 500

MANIFEST_STACKS = {
    "pyproject.toml": ("python",),
    "requirements.txt": ("python",),
    "setup.py": ("python",),
    "package.json": ("javascript-typescript",),
    "tsconfig.json": ("javascript-typescript",),
    "next.config.js": ("nextjs",),
    "next.config.mjs": ("nextjs",),
    "next.config.ts": ("nextjs",),
    "go.mod": ("go",),
    "pom.xml": ("java-spring",),
    "build.gradle": ("java-spring",),
    "build.gradle.kts": ("java-spring",),
    "cargo.toml": ("rust",),
    "gemfile": ("ruby-rails",),
    "composer.json": ("php",),
    "cmakelists.txt": ("c-cpp",),
    "dockerfile": ("docker",),
    "docker-compose.yml": ("docker",),
    "docker-compose.yaml": ("docker",),
}

EXT_STACKS = {
    ".py": "python",
    ".ts": "javascript-typescript",
    ".tsx": "javascript-typescript",
    ".js": "javascript-typescript",
    ".jsx": "javascript-typescript",
    ".go": "go",
    ".java": "java-spring",
    ".kt": "java-spring",
    ".rs": "rust",
    ".rb": "ruby-rails",
    ".php": "php",
    ".c": "c-cpp",
    ".cpp": "c-cpp",
    ".cc": "c-cpp",
    ".h": "c-cpp",
    ".tf": "terraform",
    ".hcl": "terraform",
    ".proto": "grpc",
    ".graphql": "graphql",
    ".gql": "graphql",
}

FRAMEWORK_PATTERNS = (
    ("fastapi", re.compile(r"\bfrom\s+fastapi\b|\bimport\s+fastapi\b|\bFastAPI\(")),
    ("django", re.compile(r"\bfrom\s+django\b|\bimport\s+django\b")),
    ("flask", re.compile(r"\bfrom\s+flask\b|\bimport\s+flask\b|\bFlask\(")),
    ("nextjs", re.compile(r"['\"]next(?:/[a-z-]+)?['\"]")),
    ("express", re.compile(r"['\"]express['\"]")),
    ("nestjs", re.compile(r"['\"]@nestjs/")),
    ("mcp-or-llm", re.compile(r"\b(?:FastMCP|MCPServer|McpServer|openai|anthropic|langchain|langgraph)\b")),
    ("kubernetes", re.compile(r"^\s*apiVersion:\s*(?:v1|apps/v1|batch/v1|rbac\.authorization\.k8s\.io/v1|networking\.k8s\.io/v1)\b")),
)

ENTRY_PATTERNS = (
    ("http-route", re.compile(
        r"@(?:app|router|bp)\.(?:get|post|put|delete|patch|route)\b"
        r"|\brouter\.(?:get|post|put|delete|patch|use)\("
        r"|@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b"
        r"|\bhttp\.HandleFunc\b"
        r"|\bexport\s+async\s+function\s+(?:GET|POST|PUT|DELETE|PATCH)\b"
    )),
    ("graphql-endpoint", re.compile(r"@(?:Query|Mutation|Resolver)\b|\b(?:GraphQLSchema|buildSchema|ApolloServer)\b")),
    ("grpc-service", re.compile(r"^\s*service\s+[A-Za-z0-9_]+\s*\{|\badd_[A-Za-z0-9_]+Servicer_to_server\b")),
    ("websocket-handler", re.compile(r"\b(?:WebSocketServer|WebSocketGateway|accept_websocket)\b|\bws\.on\(|\bwebsocket\.Upgrade\b")),
    ("webhook-receiver", re.compile(r"(?i)webhook.*(?:signature|hmac|verify|handler|route)|(?:route|post|get)\([^)]*webhook")),
    ("worker-or-queue", re.compile(r"@(?:celery|shared_task|SqsListener)\b|\b(?:BullMQ|QueueWorker|KafkaConsumer|pika\.BlockingConnection)\b")),
    ("ai-or-mcp-tool", re.compile(r"@(?:app\.)?tool\b|\b(?:McpServer|FastMCP|StructuredTool)\b")),
)

SINK_PATTERNS = (
    ("sql-or-orm-raw", re.compile(r"\.(?:execute|executemany|raw)\(|\$queryRawUnsafe|\bqueryRaw\b|Sequelize\.literal|\bRawSQL\b")),
    ("command-or-eval", re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output)\b|\bos\.system\(|\bchild_process\b|\beval\(|\bexec\(|\bnew\s+Function\(")),
    ("deserialization-or-xml", re.compile(r"\bpickle\.loads?\(|\byaml\.load\(|\bObjectInputStream\b|\bunserialize\(|\bDocumentBuilderFactory\b|\blxml\.etree\b")),
    ("filesystem-or-archive", re.compile(r"\b(?:send_file|FileResponse)\(|\btarfile\.open\(|\bzipfile\.ZipFile\(|\.extractall\(|\bfs\.(?:readFile|writeFile|createReadStream)\(")),
    ("outbound-http-ssrf", re.compile(r"\brequests\.(?:get|post|put|delete|request)\(|\bhttpx\.(?:get|post|Client|AsyncClient)\b|\burllib\.request\.urlopen\(|\baxios\.(?:get|post|request)\(|\bfetch\(|\bhttp\.Get\(")),
    ("template-render", re.compile(r"\brender_template_string\(|\bdangerouslySetInnerHTML\b|\bv-html\b|\.innerHTML\s*=|\bejs\.render\(")),
    ("auth-or-jwt", re.compile(r"\bjwt\.(?:decode|verify|encode|sign)\(|\bOAuth2\b|\b(?:Argon2|bcrypt|passlib|passport\.authenticate)\b")),
)

HYPOTHESIS_TEMPLATES = (
    ("injection-source-to-sink", "input-and-output", "critical",
     {"sql-or-orm-raw", "command-or-eval", "deserialization-or-xml", "filesystem-or-archive", "template-render"},
     "cybersec-web-api", ["web-sql-injection", "web-command-code-injection", "offensive-white-box-reachability-hypothesis-trees"]),
    ("ssrf-and-egress", "input-and-output", "high",
     {"outbound-http-ssrf"},
     "cybersec-web-api", ["web-ssrf", "apis-webhooks-async-messaging"]),
    ("auth-session-and-access", "application-authorization", "critical",
     {"auth-or-jwt"},
     "cybersec-web-api", ["apis-object-and-function-authorization", "identity-authn-mfa-recovery", "apis-oauth-oidc"]),
    ("business-logic-and-async", "business-logic", "high",
     set(),
     "cybersec-architecture", ["apis-business-logic-race-conditions", "apis-tenant-isolation"]),
    ("infra-and-containers", "infrastructure", "high",
     set(),
     "cybersec-infrastructure", ["containers-oci-k8s", "containers-network-rbac", "cloud-iac-serverless-edge"]),
    ("ci-and-supply-chain", "ci-and-release", "high",
     set(),
     "cybersec-dependencies", ["supply-chain-dependency-confusion-ci-triggers", "supply-chain-ci-secrets"]),
    ("ai-and-mcp-boundaries", "agents-and-integrations", "critical",
     set(),
     "cybersec-ai-mcp", ["ai-agent-trust", "ai-prompt-injection", "ai-skill-and-plugin-supply-chain-auditing"]),
    ("pqc-and-cryptography", "cryptography", "high",
     set(),
     "cybersec-infrastructure", ["cryptography-post-quantum-migration", "cryptography-crypto-agility-inventory"]),
)


def discover_repository(scope, *, max_files=MAX_FILES):
    """Fingerprint stacks, entry points, sensitive sinks, and build a hypothesis task tree."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")

    stacks = set()
    entry_points = []
    sinks = []
    ci_files = 0
    infra_files = 0
    files_scanned = 0
    manifest_entries = []
    skipped = {"binary": 0, "too-large": 0, "symlink": 0, "unsupported-path": 0, "test-or-doc": 0, "limit-reached": 0}

    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        kept = []
        for dirname in sorted(dirnames):
            cand = current_path / dirname
            if dirname in crypto_inventory.SKIP_DIRS:
                continue
            if is_link(cand):
                skipped["symlink"] += 1
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in sorted(filenames):
            file_path = current_path / filename
            if is_link(file_path):
                skipped["symlink"] += 1
                continue
            suffix = file_path.suffix.lower()
            if suffix in crypto_inventory.BINARY_EXTENSIONS:
                skipped["binary"] += 1
                continue
            rel = file_path.relative_to(root).as_posix()
            safe_rel = finding.relative_location(rel)
            if safe_rel is None:
                skipped["unsupported-path"] += 1
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue

            lower_name = filename.lower()
            if lower_name in MANIFEST_STACKS:
                stacks.update(MANIFEST_STACKS[lower_name])
            if suffix in EXT_STACKS:
                stacks.add(EXT_STACKS[suffix])
            if safe_rel.startswith(".github/workflows/") and suffix in (".yml", ".yaml"):
                stacks.add("github-actions")
                ci_files += 1
            if suffix in (".tf", ".hcl") or lower_name.startswith("dockerfile"):
                infra_files += 1

            surface = crypto_inventory.classify_surface(safe_rel)
            if surface == "test-or-doc":
                skipped["test-or-doc"] += 1
                continue

            try:
                if file_path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, safe_rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["too-large"] += 1
                continue
            if b"\x00" in raw:
                skipped["binary"] += 1
                continue

            files_scanned += 1
            digest = hashlib.sha256(raw).hexdigest()
            manifest_entries.append(f"{safe_rel}:{digest}")
            if suffix == ".graphql" or suffix == ".gql":
                if len(entry_points) < MAX_ITEMS:
                    entry_points.append({"path": safe_rel, "line": 1, "kind": "graphql-endpoint"})

            for number, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                if len(line) > MAX_LINE:
                    line = line[:MAX_LINE]
                code = crypto_inventory._code_portion(line)
                if not code.strip():
                    continue
                for fw, pat in FRAMEWORK_PATTERNS:
                    if pat.search(code):
                        stacks.add(fw)
                        if fw == "kubernetes":
                            infra_files += 1
                if len(entry_points) < MAX_ITEMS:
                    for kind, pat in ENTRY_PATTERNS:
                        if pat.search(code):
                            entry_points.append({"path": safe_rel, "line": number, "kind": kind})
                            break
                if len(sinks) < MAX_ITEMS:
                    for category, pat in SINK_PATTERNS:
                        if pat.search(code):
                            sinks.append({"path": safe_rel, "line": number, "category": category})
                            break

    entry_counts = {}
    for item in entry_points:
        entry_counts[item["kind"]] = entry_counts.get(item["kind"], 0) + 1
    sink_counts = {}
    for item in sinks:
        sink_counts[item["category"]] = sink_counts.get(item["category"], 0) + 1

    hypotheses = []
    for hid, area, priority, sink_set, skill, notes in HYPOTHESIS_TEMPLATES:
        matched_sinks = sum(sink_counts.get(cat, 0) for cat in sink_set)
        include = False
        if hid == "pqc-and-cryptography":
            include = True  # PQC readiness is always a baseline review area.
        elif hid == "infra-and-containers":
            include = infra_files > 0 or bool(stacks & {"kubernetes", "terraform", "docker"})
        elif hid == "ci-and-supply-chain":
            include = ci_files > 0 or bool(stacks & {"github-actions", "python", "javascript-typescript", "go", "java-spring", "rust"})
        elif hid == "ai-and-mcp-boundaries":
            include = "mcp-or-llm" in stacks or entry_counts.get("ai-or-mcp-tool", 0) > 0
        elif hid == "business-logic-and-async":
            include = len(entry_points) > 0 or entry_counts.get("worker-or-queue", 0) > 0
        else:
            include = matched_sinks > 0 or (hid == "auth-session-and-access" and len(entry_points) > 0)
        if include:
            hypotheses.append({
                "id": hid,
                "area": area,
                "priority": priority,
                "status": "untested",
                "entry_count": len(entry_points),
                "sink_count": matched_sinks,
                "recommended_skill": skill,
                "recommended_notes": notes,
            })

    skills = sorted({"cybersec-discovery", *(h["recommended_skill"] for h in hypotheses)})
    manifest_hash = hashlib.sha256("\n".join(manifest_entries).encode("utf-8")).hexdigest()
    return {
        "schema": SCHEMA,
        "manifest_sha256": manifest_hash,
        "complete": not skipped["limit-reached"],
        "files_scanned": files_scanned,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "stacks": sorted(stacks),
        "entry_point_counts": dict(sorted(entry_counts.items())),
        "sink_counts": dict(sorted(sink_counts.items())),
        "entry_points": entry_points,
        "sinks": sinks,
        "recommended_skills": skills,
        "hypotheses": hypotheses,
        "basis": "Deterministic lexical discovery over production text files in the declared scope. "
                 "Entry points and sinks are review candidates; reachability and exploitability require call-chain verification.",
    }


def to_assessment_inventory(report, *, revision="HEAD", mode="white-box"):
    """Convert a discovery@1 report into a valid assessment-input@1 inventory."""
    if report.get("schema") != SCHEMA:
        raise ValueError(f"Expected {SCHEMA}")
    if not isinstance(revision, str) or not coverage.ID.fullmatch(revision):
        raise ValueError("Expected a bounded revision identifier")
    if mode not in assessment.MODES:
        raise ValueError("Unknown assessment mode")
    surfaces = []
    seen_ids = set()
    for hyp in report.get("hypotheses", []):
        sid = hyp["id"]
        if sid in seen_ids or hyp["area"] not in assessment.GUIDANCE:
            continue
        seen_ids.add(sid)
        surfaces.append({
            "id": sid,
            "area": hyp["area"],
            "priority": hyp["priority"],
            "artifacts": [],
        })
    return {
        "schema": assessment.SCHEMA,
        "revision": revision,
        "mode": mode,
        "surfaces": surfaces[:64],
    }
