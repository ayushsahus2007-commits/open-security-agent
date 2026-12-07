"""Deterministic proof-and-disproof validator for agent security findings.

Enforces declared authorization metadata and ISO-8601 window bounds, source-to-sink
traceability for confirmed findings, no severity inflation on unvalidated items, and
preserved disproof records for rejected items. Never echoes untrusted finding prose.
"""
import hashlib
import re
from datetime import datetime, timezone

from . import assessment, coverage, finding

SCHEMA = "open-security-agent/review-findings@1"
OUT_SCHEMA = "open-security-agent/findings-validation@1"
VERDICTS = frozenset({"confirmed", "needs-validation", "rejected"})
SEVERITIES = frozenset({"critical", "high", "medium", "low"})
VALIDATION_METHODS = frozenset({
    "differential-replay", "regression-test", "static-call-chain", "config-evaluation",
})
PLACEHOLDER_AUTHORIZERS = frozenset({
    "nobody", "none", "null", "n/a", "na", "unknown", "tbd", "todo",
    "anonymous", "unassigned", "self", "false", "no", "anyone", "placeholder",
})
CWE_RE = re.compile(r"CWE-[0-9]{1,5}\Z")
DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")
MAX_FINDINGS = 500


def _bounded_str(value, field, limit=1000):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"Expected bounded non-empty {field}")
    return value


def _code_locator(value, field):
    obj = finding.object_at(value)
    if set(obj) != {"path", "line"}:
        raise ValueError(f"{field} requires only path and line")
    rel = finding.relative_location(obj["path"])
    line = finding.line_number(obj["line"])
    if rel is None or line is None:
        raise ValueError(f"Invalid relative path or line number in {field}")
    return rel, line


def _parse_iso_bound(raw_text, *, is_end):
    text = raw_text.strip()
    if not text:
        raise ValueError("Empty ISO-8601 bound")
    if DATE_ONLY_RE.fullmatch(text):
        suffix = "T23:59:59+00:00" if is_end else "T00:00:00+00:00"
        return datetime.fromisoformat(text + suffix)
    cleaned = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_authorization_window(window_text):
    if not isinstance(window_text, str) or "/" not in window_text:
        raise ValueError("authorization.window must be a valid ISO-8601 interval <start>/<end>")
    parts = window_text.split("/")
    if len(parts) != 2:
        raise ValueError("authorization.window must be a valid ISO-8601 interval <start>/<end>")
    try:
        start_dt = _parse_iso_bound(parts[0], is_end=False)
        end_dt = _parse_iso_bound(parts[1], is_end=True)
    except ValueError as exc:
        raise ValueError("authorization.window must be a valid ISO-8601 interval <start>/<end>") from exc
    if start_dt > end_dt:
        raise ValueError("authorization.window start must not be after end")
    return start_dt, end_dt


def _parse_reference_time(as_of):
    if as_of is None:
        return datetime.now(timezone.utc)
    if isinstance(as_of, datetime):
        return (as_of.replace(tzinfo=timezone.utc) if as_of.tzinfo is None else as_of.astimezone(timezone.utc))
    if isinstance(as_of, str):
        return _parse_iso_bound(as_of, is_end=False)
    raise ValueError("as_of must be an ISO-8601 string or datetime")


def validate_findings(raw, artifacts=(), *, as_of=None):
    """Validate a review-findings@1 ledger against authorization, proof, and disproof rules."""
    data = finding.object_at(finding.parse(raw))
    if data.get("schema") != SCHEMA:
        raise ValueError(f"Expected {SCHEMA}")
    revision = data.get("revision")
    if not isinstance(revision, str) or not coverage.ID.fullmatch(revision):
        raise ValueError("Expected a bounded revision identifier")

    auth = finding.object_at(data.get("authorization"))
    if not {"scope_id", "authorized_by", "window"} <= set(auth):
        raise ValueError("Authorization gate requires scope_id, authorized_by, and window")
    for key in ("scope_id", "authorized_by", "window"):
        _bounded_str(auth.get(key), f"authorization.{key}", 200)

    authorizer = auth["authorized_by"].strip()
    if len(authorizer) < 3 or authorizer.lower() in PLACEHOLDER_AUTHORIZERS:
        raise ValueError("authorization.authorized_by must name an authorizing principal, not a placeholder")

    start_dt, end_dt = _parse_authorization_window(auth["window"])
    ref_time = _parse_reference_time(as_of)
    if ref_time > end_dt:
        auth_state = "expired-window"
    elif ref_time < start_dt:
        auth_state = "future-window"
    else:
        auth_state = "declared-in-window"

    items = finding.array_at(data.get("findings"))
    if len(items) > MAX_FINDINGS:
        raise ValueError(f"At most {MAX_FINDINGS} findings per ledger")

    documents = assessment.evidence_documents(artifacts) if artifacts else None
    seen_ids = set()
    root_causes = set()
    duplicate_sink_count = 0
    counts = {"confirmed": 0, "needs-validation": 0, "rejected": 0}
    matched_confirmed = 0
    summaries = []

    for index, raw_item in enumerate(items):
        item = finding.object_at(raw_item)
        fid = finding.token(item.get("id"))
        if fid in seen_ids:
            raise ValueError(f"Duplicate finding identifier: {fid}")
        seen_ids.add(fid)

        verdict = item.get("verdict")
        if verdict not in VERDICTS:
            raise ValueError(f"Finding {fid}: unsupported verdict")
        cwe = item.get("cwe")
        if not isinstance(cwe, str) or not CWE_RE.fullmatch(cwe):
            raise ValueError(f"Finding {fid}: expected CWE-<digits>")
        area = item.get("area")
        if not isinstance(area, str) or area not in coverage.AREAS:
            raise ValueError(f"Finding {fid}: unknown coverage area")

        counts[verdict] += 1
        row = {
            "id": fid,
            "pointer": f"/findings/{index}",
            "verdict": verdict,
            "area": area,
            "cwe": cwe,
            "severity": None,
            "validation_method": None,
            "entry_point": None,
            "sink": None,
            "artifact_state": "not-checked",
        }

        if verdict == "confirmed":
            sev = item.get("severity")
            if sev not in SEVERITIES:
                raise ValueError(f"Confirmed finding {fid} requires severity (critical|high|medium|low)")
            ep_path, ep_line = _code_locator(item.get("entry_point"), f"{fid}.entry_point")
            sk_path, sk_line = _code_locator(item.get("sink"), f"{fid}.sink")
            _bounded_str(item.get("trust_boundary"), f"{fid}.trust_boundary", 500)
            _bounded_str(item.get("disproof_attempt"), f"{fid}.disproof_attempt", 1000)
            ev_count = coverage.validate_evidence(item.get("evidence"))
            if ev_count == 0:
                raise ValueError(f"Confirmed finding {fid} requires at least one evidence reference")
            vmethod = item.get("validation_method")
            if vmethod is not None:
                if not isinstance(vmethod, str) or vmethod not in VALIDATION_METHODS:
                    raise ValueError(f"Confirmed finding {fid}: unsupported validation_method")
                row["validation_method"] = vmethod
            rc_key = (
                _code_locator(item["root_cause"], f"{fid}.root_cause")
                if "root_cause" in item and item["root_cause"] is not None
                else (sk_path, sk_line)
            )
            if rc_key in root_causes:
                duplicate_sink_count += 1
            else:
                root_causes.add(rc_key)

            row["severity"] = sev
            row["entry_point"] = {"path": ep_path, "line": ep_line}
            row["sink"] = {"path": sk_path, "line": sk_line}
            if documents is not None:
                states = [assessment.reference_state(documents, ref) for ref in item["evidence"]]
                if all(st == "verified-reference" for st in states):
                    row["artifact_state"] = "digest-and-pointer-matched"
                    matched_confirmed += 1
                else:
                    row["artifact_state"] = "evidence-gap"
            else:
                row["artifact_state"] = "structure-only"

        elif verdict == "needs-validation":
            if "severity" in item and item["severity"] is not None:
                raise ValueError(f"Unvalidated finding {fid} must not carry a severity")
            _bounded_str(item.get("missing_evidence"), f"{fid}.missing_evidence", 1000)

        else:  # rejected
            _bounded_str(item.get("disproof_reason"), f"{fid}.disproof_reason", 1000)

        summaries.append(row)

    return {
        "schema": OUT_SCHEMA,
        "revision": revision,
        "ledger_sha256": hashlib.sha256(raw).hexdigest(),
        "authorization_gate": auth_state,
        "authorization_window_checked_at": ref_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "counts": counts,
        "confirmed_with_matched_artifacts": matched_confirmed,
        "distinct_root_causes": len(root_causes),
        "duplicate_sink_count": duplicate_sink_count,
        "findings": summaries,
        "basis": "Checks declared authorization fields, ISO-8601 window bounds, verdict invariants, source-to-sink "
                 "locators, and supplied artifact digests/pointers. Does not verify authorizer identity/signatures "
                 "or runtime exploitability.",
    }
