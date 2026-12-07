"""Validate local Sigma detection rules for metadata, logsource, condition integrity, and performance hazards.

Reads JSON or YAML Sigma rules without echoing untrusted prose. Works with PyYAML when
installed and falls back to a bounded pure-stdlib YAML subset parser for standard Sigma files.
"""
import hashlib
import os
import re
from pathlib import Path

from . import crypto_inventory, finding
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/sigma-validation@1"
DIR_SCHEMA = "open-security-agent/sigma-validation-directory@1"
MAX_BYTES = 256 * 1024
MAX_FILES = 500
VALID_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
VALID_STATUSES = frozenset({"stable", "test", "experimental", "deprecated", "unsupported"})
ATTACK_TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?\Z")
ATTACK_TACTICS = frozenset({
    "attack.reconnaissance",
    "attack.resource_development",
    "attack.initial_access",
    "attack.execution",
    "attack.persistence",
    "attack.privilege_escalation",
    "attack.defense_evasion",
    "attack.credential_access",
    "attack.discovery",
    "attack.lateral_movement",
    "attack.collection",
    "attack.command_and_control",
    "attack.exfiltration",
    "attack.impact",
})
COND_KEYWORDS = frozenset({
    "and", "or", "not", "of", "them", "all", "1", "by", "near", "count",
})


def _yaml_loader():
    try:
        import yaml
    except ImportError:
        return None
    return yaml


def _parse_scalar(text):
    val = text.strip()
    if not val:
        return ""
    if (val.startswith("'") and val.endswith("'")) or (val.startswith('"') and val.endswith('"')):
        return val[1:-1]
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    if val.lower() in ("null", "~"):
        return None
    return val


def _parse_simple_yaml(raw):
    """Minimal pure-stdlib parser for standard indentation-based Sigma YAML rules."""
    lines = raw.decode("utf-8").splitlines()
    root = {}
    stack = [(-1, root)]

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if stripped.startswith("- "):
            val = _parse_scalar(stripped[2:])
            if isinstance(parent, list):
                parent.append(val)
            continue

        if ":" not in stripped:
            continue
        key, _, rest = stripped.partition(":")
        key = key.strip()
        rest = rest.strip()
        if not isinstance(parent, dict):
            continue
        if rest:
            parent[key] = _parse_scalar(rest)
        else:
            # Peek whether next non-empty line at deeper indent is a list item
            idx = lines.index(raw_line)
            is_list = False
            for nxt in lines[idx + 1:]:
                ns = nxt.strip()
                if not ns or ns.startswith("#"):
                    continue
                nindent = len(nxt) - len(nxt.lstrip(" "))
                if nindent > indent and ns.startswith("- "):
                    is_list = True
                break
            container = [] if is_list else {}
            parent[key] = container
            stack.append((indent, container))
    return root


def _parse_rule(raw, name=None):
    if len(raw) > MAX_BYTES:
        raise ValueError("Sigma rule exceeds 256 KiB")
    if b"\x00" in raw:
        raise ValueError("Sigma rule must be UTF-8 text, not binary")
    stripped = raw.lstrip()
    if stripped.startswith(b"{"):
        return finding.object_at(finding.parse(raw))
    yaml = _yaml_loader()
    if yaml is not None:
        doc = yaml.safe_load(raw.decode("utf-8"))
        return finding.object_at(doc)
    return finding.object_at(_parse_simple_yaml(raw))


def _condition_tokens(condition):
    cleaned = re.sub(r"[()|]", " ", condition)
    tokens = []
    for tok in cleaned.split():
        low = tok.lower()
        if low in COND_KEYWORDS or tok.isdigit():
            continue
        tokens.append(tok)
    return tokens


def _has_unbounded_wildcard(selection):
    """True when a selection relies solely on leading+trailing wildcards (*foo*)."""
    if isinstance(selection, list):
        return any(_has_unbounded_wildcard(item) for item in selection)
    if not isinstance(selection, dict):
        return False
    has_exact = False
    has_double_wild = False
    for key, val in selection.items():
        if "|contains" in str(key).lower():
            has_double_wild = True
            continue
        vals = val if isinstance(val, list) else [val]
        for item in vals:
            if isinstance(item, str) and len(item) > 2 and item.startswith("*") and item.endswith("*"):
                has_double_wild = True
            elif isinstance(item, (str, int, bool)):
                has_exact = True
    return has_double_wild and not has_exact


def validate_sigma(raw, name=None):
    """Validate one Sigma rule (JSON or YAML) against S01-S06 quality gates."""
    path = None
    if name is not None:
        path = finding.relative_location(name)
        if path is None:
            raise ValueError("Use a supported relative source path")
    doc = _parse_rule(raw, path)
    checks = []

    def record(rule_id, passed, guidance):
        checks.append({"rule": rule_id, "state": "pass" if passed else "review", "guidance": guidance})

    # S01: required metadata
    s01 = (
        isinstance(doc.get("title"), str) and bool(doc["title"].strip())
        and isinstance(doc.get("id"), str) and bool(finding.TOKEN.fullmatch(doc["id"]))
        and str(doc.get("status", "")).lower() in VALID_STATUSES
        and str(doc.get("level", "")).lower() in VALID_LEVELS
    )
    record("S01", s01, "Declare title, stable id, valid status, and level (informational..critical).")

    # S02: logsource
    ls = doc.get("logsource")
    s02 = isinstance(ls, dict) and any(
        isinstance(ls.get(k), str) and bool(ls[k].strip()) for k in ("category", "product", "service")
    )
    record("S02", s02, "Declare logsource with at least one of category, product, or service.")

    # S03: detection condition & selection integrity
    det = doc.get("detection")
    s03 = False
    if isinstance(det, dict) and isinstance(det.get("condition"), str) and det["condition"].strip():
        selections = {k for k in det if k not in ("condition", "timeframe")}
        cond = det["condition"]
        if selections:
            if "them" in cond.split():
                s03 = True
            else:
                refs = _condition_tokens(cond)
                matched = set()
                missing = []
                for ref in refs:
                    if "*" in ref:
                        prefix = ref.rstrip("*")
                        hits = {s for s in selections if s.startswith(prefix)}
                        if hits:
                            matched.update(hits)
                        else:
                            missing.append(ref)
                    elif ref in selections:
                        matched.add(ref)
                    else:
                        missing.append(ref)
                unused = selections - matched
                s03 = bool(refs) and not missing and not unused
    record("S03", s03, "Ensure detection.condition references only defined selections and leaves no unused selections.")

    # S04: falsepositives documented
    fps = doc.get("falsepositives")
    s04 = isinstance(fps, list) and any(isinstance(x, str) and x.strip() for x in fps)
    record("S04", s04, "Document expected falsepositives to guide SOC triage.")

    # S05: ATT&CK tag syntax
    tags = doc.get("tags")
    if tags is None:
        s05 = True
    elif isinstance(tags, list):
        attack_tags = [t for t in tags if isinstance(t, str) and t.lower().startswith("attack.")]
        s05 = all(
            bool(ATTACK_TECHNIQUE_RE.fullmatch(t)) or t in ATTACK_TACTICS
            for t in attack_tags
        )
    else:
        s05 = False
    record("S05", s05, "Use valid MITRE ATT&CK tag syntax (attack.tXXXX or attack.<tactic>).")

    # S06: no standalone unbounded wildcard selection
    s06 = True
    if isinstance(det, dict):
        for k, v in det.items():
            if k not in ("condition", "timeframe") and _has_unbounded_wildcard(v):
                s06 = False
                break
    record("S06", s06, "Pair wildcard/contains matchers with at least one anchored field constraint to prevent SIEM noise.")

    passed_count = sum(c["state"] == "pass" for c in checks)
    review_count = len(checks) - passed_count
    return {
        "schema": SCHEMA,
        "path": path,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "rule_id": doc.get("id") if isinstance(doc.get("id"), str) and finding.TOKEN.fullmatch(doc["id"]) else None,
        "level": str(doc.get("level", "")).lower() if str(doc.get("level", "")).lower() in VALID_LEVELS else None,
        "status": str(doc.get("status", "")).lower() if str(doc.get("status", "")).lower() in VALID_STATUSES else None,
        "state": "pass" if review_count == 0 else "review",
        "counts": {"pass": passed_count, "review": review_count},
        "checks": checks,
        "basis": "Static Sigma rule structure and quality checks. Backend field mapping and live telemetry coverage require separate verification.",
    }


def validate_sigma_directory(scope, *, max_files=MAX_FILES):
    """Validate all Sigma YAML/JSON rules inside a declared directory."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")

    results = []
    manifest_entries = []
    files_scanned = 0
    skipped = {"symlink": 0, "too-large": 0, "unparseable": 0, "limit-reached": 0}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(
            d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d)
        )
        for filename in sorted(filenames):
            fp = current_path / filename
            if fp.suffix.lower() not in (".yml", ".yaml", ".json"):
                continue
            if is_link(fp):
                skipped["symlink"] += 1
                continue
            rel = finding.relative_location(fp.relative_to(root).as_posix())
            if rel is None:
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                raw = read_scoped(root, rel, limit=MAX_BYTES)
                res = validate_sigma(raw, rel)
            except (OSError, ValueError):
                skipped["unparseable"] += 1
                continue
            files_scanned += 1
            manifest_entries.append(f"{rel}:{res['source_sha256']}")
            results.append(res)

    return {
        "schema": DIR_SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(manifest_entries).encode("utf-8")).hexdigest(),
        "complete": not skipped["limit-reached"],
        "rules_checked": files_scanned,
        "passing_rules": sum(r["state"] == "pass" for r in results),
        "review_rules": sum(r["state"] == "review" for r in results),
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "rules": results,
        "basis": "Static Sigma validation across scoped files. Does not execute SIEM queries.",
    }
