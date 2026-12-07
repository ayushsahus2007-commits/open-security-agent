"""Agentic SOC alert fusion (Wazuh, Suricata, OCSF) and tamper-evident workflow ledger verification.

Inspired by Vigil, AiSOC, agentic-soc, and LangGraph checkpointing: compresses raw alert streams
into bounded investigation cases without echoing private IPs/usernames/payloads, and verifies
hash-chained multi-agent execution ledgers with staleness and human-approval gates.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

from . import assessment, coverage, finding

FUSION_SCHEMA = "open-security-agent/soc-fusion@1"
WORKFLOW_INPUT_SCHEMA = "open-security-agent/workflow-run@1"
WORKFLOW_OUT_SCHEMA = "open-security-agent/workflow-ledger@1"
SOURCES = ("wazuh", "suricata", "ocsf")
MAX_BYTES = 2 * 1024 * 1024
MAX_CASES = 200
VALID_ROLES = frozenset({"red", "security-review", "yellow", "blue", "security-builder", "purple", "orange", "green"})
ACTION_CLASSES = frozenset({"read-only", "edit-local", "containment", "active-test"})
GATED_ACTIONS = frozenset({"containment", "active-test"})
TECH_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _bucket_15m(ts_text):
    if not isinstance(ts_text, str) or not ts_text.strip():
        return "unknown-window"
    try:
        cleaned = ts_text.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned).astimezone(timezone.utc)
        minute = (dt.minute // 15) * 15
        return dt.strftime("%Y-%m-%dT%H:") + f"{minute:02d}Z"
    except ValueError:
        return "unknown-window"


def _extract_alert(source, obj):
    if source == "wazuh":
        rule = finding.object_at(obj.get("rule") or {})
        rid = str(rule.get("id", "unknown"))
        rid = rid if finding.TOKEN.fullmatch(rid) else "unknown"
        lvl = rule.get("level")
        sev = int(lvl) if isinstance(lvl, int) and not isinstance(lvl, bool) else 0
        mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
        techs = [t for t in (mitre.get("id") or []) if isinstance(t, str) and TECH_RE.fullmatch(t)]
        ts = obj.get("timestamp")
        return rid, sev, techs, _bucket_15m(ts)

    if source == "suricata":
        alert = finding.object_at(obj.get("alert") or {})
        sid = str(alert.get("signature_id", "unknown"))
        sid = sid if finding.TOKEN.fullmatch(sid) else "unknown"
        sev_raw = alert.get("severity")
        sev = (4 - sev_raw) * 3 if isinstance(sev_raw, int) and 1 <= sev_raw <= 3 else 0
        cat = str(alert.get("category", ""))
        techs = TECH_RE.findall(cat)
        return sid, sev, techs, _bucket_15m(obj.get("timestamp"))

    # OCSF Detection Finding
    finding_info = obj.get("finding_info") if isinstance(obj.get("finding_info"), dict) else {}
    uid = str(finding_info.get("uid") or obj.get("class_uid") or "ocsf-event")
    uid = uid if finding.TOKEN.fullmatch(uid) else "ocsf-event"
    sev_id = obj.get("severity_id")
    sev = int(sev_id) * 2 if isinstance(sev_id, int) and not isinstance(sev_id, bool) else 0
    techs = []
    for atk in obj.get("attacks") or []:
        if isinstance(atk, dict):
            tech = atk.get("technique")
            if isinstance(tech, dict) and isinstance(tech.get("uid"), str) and TECH_RE.fullmatch(tech["uid"]):
                techs.append(tech["uid"])
    ts = obj.get("time_dt") or obj.get("time")
    ts_str = ts if isinstance(ts, str) else None
    return uid, sev, techs, _bucket_15m(ts_str)


def fuse_alerts(source, raw):
    """Deduplicate and cluster JSONL SOC alerts into bounded investigation cases."""
    if source not in SOURCES:
        raise ValueError(f"Unsupported SOC source {source!r}. Choose from: {', '.join(SOURCES)}")
    if len(raw) > MAX_BYTES:
        raise ValueError("SOC alert export exceeds 2 MiB")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("Alert export must be UTF-8")
    text = raw.decode("utf-8-sig")

    clusters = {}
    raw_count = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        obj = finding.object_at(json.loads(line, object_pairs_hook=finding.unique_fields))
        raw_count += 1
        rid, sev, techs, window = _extract_alert(source, obj)
        tech_key = tuple(sorted(set(techs)))
        key = (window, rid, tech_key)
        bucket = clusters.setdefault(key, {
            "window_15m": window,
            "rule_id": rid,
            "mitre_techniques": list(tech_key),
            "alert_count": 0,
            "max_severity": 0,
            "sample_lines": [],
        })
        bucket["alert_count"] += 1
        bucket["max_severity"] = max(bucket["max_severity"], sev)
        if len(bucket["sample_lines"]) < 10:
            bucket["sample_lines"].append(number)

    cases = sorted(clusters.values(), key=lambda c: (-c["max_severity"], -c["alert_count"], c["window_15m"], c["rule_id"]))
    truncated = len(cases) > MAX_CASES
    cases = cases[:MAX_CASES]
    ratio = round(raw_count / len(cases), 2) if cases else 0.0

    return {
        "schema": FUSION_SCHEMA,
        "source": source,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_alert_count": raw_count,
        "case_count": len(cases),
        "compression_ratio": ratio,
        "truncated": truncated,
        "containment_requires_human_approval": True,
        "cases": cases,
        "basis": "Deterministic 15-minute rule/technique fusion over supplied JSONL alerts. "
                 "Omits IPs, hostnames, usernames, and raw event payloads.",
    }


def compute_step_hash(step):
    """Compute canonical SHA-256 digest of a workflow run step."""
    canonical = {
        "step_id": step["step_id"],
        "role": step["role"],
        "action_class": step["action_class"],
        "input_sha256s": sorted(step["input_sha256s"]),
        "prev_step_sha256": step["prev_step_sha256"],
        "human_approval_ref": step.get("human_approval_ref"),
    }
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def verify_workflow_ledger(raw, artifacts=()):
    """Verify hash-chain integrity, input freshness, and human-approval gates on a workflow-run@1 ledger."""
    data = finding.object_at(finding.parse(raw))
    if data.get("schema") != WORKFLOW_INPUT_SCHEMA:
        raise ValueError(f"Expected {WORKFLOW_INPUT_SCHEMA}")
    revision = data.get("revision")
    if not isinstance(revision, str) or not coverage.ID.fullmatch(revision):
        raise ValueError("Expected a bounded revision identifier")
    steps = finding.array_at(data.get("steps"))
    if not steps or len(steps) > 500:
        raise ValueError("Workflow run must contain between 1 and 500 steps")

    supplied_hashes = {hashlib.sha256(item).hexdigest() for item in artifacts} if artifacts else None
    expected_prev = "genesis"
    chain_valid = True
    stale_steps = []
    unapproved_steps = []
    checked_steps = []

    for index, raw_step in enumerate(steps):
        step = finding.object_at(raw_step)
        sid = finding.token(step.get("step_id"))
        role = step.get("role")
        if role not in VALID_ROLES:
            raise ValueError(f"Step {sid}: unknown role")
        action = step.get("action_class")
        if action not in ACTION_CLASSES:
            raise ValueError(f"Step {sid}: unknown action_class")
        inputs = finding.array_at(step.get("input_sha256s", []))
        if any(not isinstance(h, str) or not finding.DIGEST.fullmatch(h) for h in inputs):
            raise ValueError(f"Step {sid}: invalid input SHA-256")
        prev_hash = step.get("prev_step_sha256")
        recorded_hash = step.get("step_sha256")
        if not isinstance(recorded_hash, str) or not finding.DIGEST.fullmatch(recorded_hash):
            raise ValueError(f"Step {sid}: invalid step_sha256")

        expected_hash = compute_step_hash(step)
        hash_ok = (prev_hash == expected_prev) and (recorded_hash == expected_hash)
        if not hash_ok:
            chain_valid = False
        expected_prev = recorded_hash

        approval_ref = step.get("human_approval_ref")
        approval_ok = True
        if action in GATED_ACTIONS:
            if not isinstance(approval_ref, str) or not finding.TOKEN.fullmatch(approval_ref):
                approval_ok = False
                unapproved_steps.append(sid)

        fresh = "not-checked"
        if supplied_hashes is not None and inputs:
            if all(h in supplied_hashes for h in inputs):
                fresh = "fresh"
            else:
                fresh = "stale-input"
                stale_steps.append(sid)

        checked_steps.append({
            "index": index,
            "step_id": sid,
            "role": role,
            "action_class": action,
            "hash_chain_ok": hash_ok,
            "approval_gate_ok": approval_ok,
            "input_freshness": fresh,
        })

    if not chain_valid:
        verdict = "tampered-chain"
    elif unapproved_steps:
        verdict = "blocked-missing-approval"
    elif stale_steps:
        verdict = "stale-inputs"
    else:
        verdict = "verified"

    return {
        "schema": WORKFLOW_OUT_SCHEMA,
        "revision": revision,
        "ledger_sha256": hashlib.sha256(raw).hexdigest(),
        "step_count": len(checked_steps),
        "chain_valid": chain_valid,
        "verdict": verdict,
        "stale_steps": stale_steps,
        "unapproved_steps": unapproved_steps,
        "steps": checked_steps,
        "basis": "Verifies SHA-256 hash chaining, human-approval gates on gated actions, and input digest freshness.",
    }
