"""Validate local Sigma detection rules for metadata, logsource, condition integrity, and wildcard hazards.

Reads JSON or YAML Sigma rules (including multi-document action: global collections and
correlation rules) without echoing untrusted prose. Works with PyYAML when installed and
falls back to a bounded pure-stdlib YAML subset parser.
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
VALID_CORRELATION_TYPES = frozenset({
    "event_count", "value_count", "temporal", "temporal_ordered", "value_sum", "value_avg",
})
ATTACK_ID_RE = re.compile(r"^attack\.(?:t\d{4}(?:\.\d{3})?|[sgmc]\d{4}|ds\d{4})\Z")
ATTACK_TACTICS = frozenset({
    "attack.reconnaissance",
    "attack.resource-development", "attack.resource_development",
    "attack.initial-access", "attack.initial_access",
    "attack.execution",
    "attack.persistence",
    "attack.privilege-escalation", "attack.privilege_escalation",
    "attack.defense-evasion", "attack.defense_evasion",
    "attack.credential-access", "attack.credential_access",
    "attack.discovery",
    "attack.lateral-movement", "attack.lateral_movement",
    "attack.collection",
    "attack.command-and-control", "attack.command_and_control",
    "attack.exfiltration",
    "attack.impact",
    # ICS & Mobile ATT&CK tactics used in SigmaHQ
    "attack.inhibit-response-function", "attack.inhibit_response_function",
    "attack.impair-process-control", "attack.impair_process_control",
    "attack.evasion",
    "attack.network-effects", "attack.network_effects",
    "attack.remote-service-effects", "attack.remote_service_effects",
})
COND_KEYWORDS = frozenset({
    "and", "or", "not", "of", "them", "all", "1", "by", "near", "count",
})
COND_TOKEN_RE = re.compile(r"[A-Za-z0-9_*.-]+")
DOC_SEP_RE = re.compile(r"(?m)^---\s*$")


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


def _parse_simple_yaml_block(text):
    """Minimal pure-stdlib parser for one indentation-based Sigma YAML document."""
    lines = text.splitlines()
    root = {}
    stack = [(-1, root)]

    for line_idx, raw_line in enumerate(lines):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped == "...":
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
            raise ValueError("Invalid YAML syntax in Sigma rule")
        key, _, rest = stripped.partition(":")
        key = key.strip()
        rest = rest.strip()
        if not isinstance(parent, dict):
            continue
        if rest:
            if (rest.startswith("[") and not rest.endswith("]")) or (rest.startswith("{") and not rest.endswith("}")):
                raise ValueError("Invalid YAML syntax in Sigma rule")
            parent[key] = _parse_scalar(rest)
        else:
            is_list = False
            for nxt in lines[line_idx + 1:]:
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


def _merge_global(defaults, doc):
    merged = dict(defaults)
    for key, val in doc.items():
        if key == "action":
            continue
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            combined = dict(merged[key])
            combined.update(val)
            merged[key] = combined
        else:
            merged[key] = val
    return merged


def _parse_rule_documents(raw):
    """Parse one or more Sigma documents from JSON or YAML, resolving action: global blocks."""
    if len(raw) > MAX_BYTES:
        raise ValueError("Sigma rule exceeds 256 KiB")
    if b"\x00" in raw:
        raise ValueError("Sigma rule must be UTF-8 text, not binary")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Sigma rule must be valid UTF-8") from exc

    stripped = text.lstrip()
    if stripped.startswith("{"):
        return [finding.object_at(finding.parse(raw))]
    if stripped.startswith("["):
        return []

    yaml = _yaml_loader()
    if yaml is not None:
        try:
            loaded = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            raise ValueError("Invalid YAML syntax in Sigma rule") from exc
    else:
        blocks = [b for b in DOC_SEP_RE.split(text) if b.strip()]
        loaded = [_parse_simple_yaml_block(b) for b in blocks]

    docs = []
    global_defaults = {}
    for item in loaded:
        if item is None:
            continue
        if not isinstance(item, dict):
            raise ValueError("Expected a YAML mapping document")
        action = str(item.get("action", "")).lower()
        if action == "global":
            global_defaults = {k: v for k, v in item.items() if k != "action"}
            continue
        if action == "reset":
            global_defaults = {}
            continue
        docs.append(_merge_global(global_defaults, item) if global_defaults else item)
    return docs


def _is_sigma_document(doc):
    return isinstance(doc, dict) and any(k in doc for k in ("detection", "logsource", "correlation"))


def _condition_tokens(condition):
    main = condition.split("|", 1)[0]
    tokens = []
    has_them = False
    for tok in COND_TOKEN_RE.findall(main):
        low = tok.lower()
        if low == "them":
            has_them = True
            continue
        if low in COND_KEYWORDS or tok.isdigit():
            continue
        tokens.append(tok)
    return tokens, has_them


def _negated_selections(condition, selections):
    """Identify selections that only appear after `not` or follow the Sigma `filter*` convention."""
    negated = {s for s in selections if s.lower().startswith("filter")}
    main = condition.split("|", 1)[0]
    for match in re.finditer(r"(?i)\bnot\s+(?:(?:1|all)\s+of\s+)?([A-Za-z0-9_*.-]+)", main):
        ref = match.group(1)
        if "*" in ref:
            prefix = ref.rstrip("*")
            negated.update(s for s in selections if s.startswith(prefix))
        elif ref in selections:
            negated.add(ref)
    return negated


def _inspect_selection_wildcards(selection):
    """Return (has_anchored_or_substantive, has_bare_or_short_wildcard) for a positive selection."""
    if isinstance(selection, list):
        anchored = False
        short_wild = False
        for item in selection:
            a, w = _inspect_selection_wildcards(item)
            anchored = anchored or a
            short_wild = short_wild or w
        return anchored, short_wild
    if not isinstance(selection, dict):
        if isinstance(selection, str):
            core = selection.strip("*? ")
            if len(core) >= 4:
                return True, False
            if "*" in selection or "?" in selection:
                return False, True
            return bool(core), False
        return isinstance(selection, (int, bool)), False

    anchored = False
    short_wild = False
    for key, val in selection.items():
        key_low = str(key).lower()
        is_contains = "|contains" in key_low
        is_anchored_mod = any(m in key_low for m in ("|startswith", "|endswith", "|re", "|cidr", "|base64"))
        vals = val if isinstance(val, list) else [val]
        for item in vals:
            if isinstance(item, dict):
                a, w = _inspect_selection_wildcards(item)
                anchored = anchored or a
                short_wild = short_wild or w
            elif isinstance(item, str):
                core = item.replace("*", "").replace("?", "").strip()
                if item.strip() in ("*", "**", "?", ""):
                    short_wild = True
                elif is_contains:
                    if len(core) >= 4:
                        anchored = True
                    else:
                        short_wild = True
                elif is_anchored_mod:
                    if len(core) >= 2:
                        anchored = True
                    else:
                        short_wild = True
                elif item.startswith("*") and item.endswith("*"):
                    if len(core) >= 4:
                        anchored = True
                    else:
                        short_wild = True
                else:
                    anchored = True
            elif isinstance(item, (int, bool)):
                anchored = True
    return anchored, short_wild


def _validate_doc(doc, raw_sha256, path=None):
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

    corr = doc.get("correlation")
    is_correlation = isinstance(corr, dict)

    # S02: logsource (optional on Sigma correlation rules that reference sub-rules)
    ls = doc.get("logsource")
    s02 = (
        isinstance(ls, dict) and any(
            isinstance(ls.get(k), str) and bool(ls[k].strip()) for k in ("category", "product", "service")
        )
    ) or (is_correlation and bool(corr.get("rules")))
    record("S02", s02, "Declare logsource with at least one of category, product, or service (or correlation.rules).")

    # S03: detection condition & selection integrity (or correlation schema)
    det = doc.get("detection")
    s03 = False
    if is_correlation:
        ctype = str(corr.get("type", "")).lower()
        rules_ref = corr.get("rules")
        s03 = ctype in VALID_CORRELATION_TYPES and (
            (isinstance(rules_ref, list) and bool(rules_ref))
            or (isinstance(rules_ref, str) and bool(rules_ref.strip()))
        )
    elif isinstance(det, dict) and isinstance(det.get("condition"), str) and det["condition"].strip():
        selections = {k for k in det if k not in ("condition", "timeframe")}
        cond = det["condition"]
        if selections:
            refs, has_them = _condition_tokens(cond)
            matched = set(selections) if has_them else set()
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
            s03 = (has_them or bool(refs)) and not missing and not unused
    record("S03", s03, "Ensure detection.condition references only defined selections and leaves no unused selections.")

    # S04: falsepositives documented (list of strings or non-empty scalar like 'Unknown')
    fps = doc.get("falsepositives")
    s04 = (
        (isinstance(fps, list) and any(isinstance(x, str) and x.strip() for x in fps))
        or (isinstance(fps, str) and bool(fps.strip()))
    )
    record("S04", s04, "Document expected falsepositives to guide SOC triage.")

    # S05: ATT&CK tag syntax (official hyphenated and underscored tactics, techniques, software, groups)
    tags = doc.get("tags")
    if tags is None:
        s05 = True
    elif isinstance(tags, list):
        attack_tags = [t for t in tags if isinstance(t, str) and t.lower().startswith("attack.")]
        s05 = all(
            bool(ATTACK_ID_RE.fullmatch(t)) or t in ATTACK_TACTICS
            for t in attack_tags
        )
    else:
        s05 = False
    record("S05", s05, "Use lowercase MITRE ATT&CK tags (attack.tXXXX, attack.sXXXX, attack.gXXXX, or attack.<tactic>).")

    # S06: no bare or ultra-short unanchored wildcard as the entire positive detection
    s06 = True
    if isinstance(det, dict) and isinstance(det.get("condition"), str):
        selections = {k for k in det if k not in ("condition", "timeframe")}
        negated = _negated_selections(det["condition"], selections)
        refs, has_them = _condition_tokens(det["condition"])
        if has_them:
            referenced = set(selections)
        else:
            referenced = set()
            for ref in refs:
                if "*" in ref:
                    prefix = ref.rstrip("*")
                    referenced.update(s for s in selections if s.startswith(prefix))
                elif ref in selections:
                    referenced.add(ref)
        positive_sels = [k for k in referenced if k not in negated]
        if positive_sels:
            any_anchored = False
            any_short_wild = False
            for k in positive_sels:
                a, w = _inspect_selection_wildcards(det[k])
                any_anchored = any_anchored or a
                any_short_wild = any_short_wild or w
            if any_short_wild and not any_anchored:
                s06 = False
    record("S06", s06, "Avoid bare '*' or ultra-short unanchored wildcards without an anchored field or substantive substring.")

    passed_count = sum(c["state"] == "pass" for c in checks)
    review_count = len(checks) - passed_count
    return {
        "schema": SCHEMA,
        "path": path,
        "source_sha256": raw_sha256,
        "rule_id": doc.get("id") if isinstance(doc.get("id"), str) and finding.TOKEN.fullmatch(doc["id"]) else None,
        "level": str(doc.get("level", "")).lower() if str(doc.get("level", "")).lower() in VALID_LEVELS else None,
        "status": str(doc.get("status", "")).lower() if str(doc.get("status", "")).lower() in VALID_STATUSES else None,
        "state": "pass" if review_count == 0 else "review",
        "counts": {"pass": passed_count, "review": review_count},
        "checks": checks,
        "basis": "Static Sigma rule structure and quality checks. Backend field mapping and live telemetry coverage require separate verification.",
    }


def validate_sigma(raw, name=None):
    """Validate one Sigma rule file (JSON or single/multi-doc YAML) against S01-S06 quality gates."""
    path = None
    if name is not None:
        path = finding.relative_location(name)
        if path is None:
            raise ValueError("Use a supported relative source path")
    docs = _parse_rule_documents(raw)
    if not docs:
        raise ValueError("No Sigma rule document found")
    raw_sha = hashlib.sha256(raw).hexdigest()
    return _validate_doc(docs[0], raw_sha, path)


def validate_sigma_directory(scope, *, max_files=MAX_FILES):
    """Validate all Sigma YAML/JSON rules inside a declared directory without failing on non-Sigma files."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")

    results = []
    manifest_entries = []
    rules_checked = 0
    skipped = {"symlink": 0, "too-large": 0, "unparseable": 0, "non-sigma": 0, "limit-reached": 0}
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
            if rules_checked >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if fp.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
                docs = _parse_rule_documents(raw)
            except (OSError, ValueError, UnicodeDecodeError):
                skipped["unparseable"] += 1
                continue

            sigma_docs = [d for d in docs if _is_sigma_document(d)]
            if not sigma_docs:
                skipped["non-sigma"] += 1
                continue

            raw_sha = hashlib.sha256(raw).hexdigest()
            manifest_entries.append(f"{rel}:{raw_sha}")
            for doc in sigma_docs:
                if rules_checked >= max_files:
                    skipped["limit-reached"] += 1
                    break
                results.append(_validate_doc(doc, raw_sha, rel))
                rules_checked += 1

    return {
        "schema": DIR_SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(manifest_entries).encode("utf-8")).hexdigest(),
        "complete": not (skipped["limit-reached"] or skipped["unparseable"]),
        "rules_checked": rules_checked,
        "passing_rules": sum(r["state"] == "pass" for r in results),
        "review_rules": sum(r["state"] == "review" for r in results),
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "rules": results,
        "basis": "Static Sigma validation across scoped Sigma files (skipping non-Sigma YAML/JSON). Does not execute SIEM queries.",
    }
