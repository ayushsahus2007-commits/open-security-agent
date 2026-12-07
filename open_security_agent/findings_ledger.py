"""Deterministic proof-and-disproof validator for agent security findings.

Enforces authorization gating, source-to-sink traceability for confirmed findings,
no severity inflation on unvalidated items, and preserved disproof records for rejected items.
Never echoes untrusted finding prose into the validation output.
"""
import hashlib
import re

from . import assessment, coverage, finding

SCHEMA = "open-security-agent/review-findings@1"
OUT_SCHEMA = "open-security-agent/findings-validation@1"
VERDICTS = frozenset({"confirmed", "needs-validation", "rejected"})
SEVERITIES = frozenset({"critical", "high", "medium", "low"})
CWE_RE = re.compile(r"CWE-[0-9]{1,5}\Z")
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


def validate_findings(raw, artifacts=()):
    """Validate a findings@1 ledger against strict proof, authorization, and disproof rules."""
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

    items = finding.array_at(data.get("findings"))
    if len(items) > MAX_FINDINGS:
        raise ValueError(f"At most {MAX_FINDINGS} findings per ledger")

    documents = assessment.evidence_documents(artifacts) if artifacts else None
    seen_ids = set()
    counts = {"confirmed": 0, "needs-validation": 0, "rejected": 0}
    verified_confirmed = 0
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
            row["severity"] = sev
            row["entry_point"] = {"path": ep_path, "line": ep_line}
            row["sink"] = {"path": sk_path, "line": sk_line}
            if documents is not None:
                states = [assessment.reference_state(documents, ref) for ref in item["evidence"]]
                if all(st == "verified-reference" for st in states):
                    row["artifact_state"] = "verified-reference"
                    verified_confirmed += 1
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
        "authorization_gate": "verified",
        "counts": counts,
        "confirmed_with_verified_artifacts": verified_confirmed,
        "findings": summaries,
        "basis": "Validates authorization metadata, verdict invariants, source-to-sink locators, and evidence hashes/pointers. "
                 "Never echoes untrusted prose. Does not execute code or confirm runtime exploitability.",
    }
