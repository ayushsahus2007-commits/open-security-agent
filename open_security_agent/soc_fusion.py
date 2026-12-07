"""Agentic SOC alert fusion (Wazuh, Suricata, OCSF) and hash-chained workflow ledger verification.

Compresses raw JSONL alert streams into bounded 15-minute investigation cases with
domain-separated hashed entity keys and target-spread counts (never echoing raw IPs,
hostnames, or usernames), and verifies internal hash-chain consistency, optional external
head anchoring, declared approval references, and input digest freshness.
"""
import hashlib
import hmac
import secrets
import json
import re
from datetime import datetime, timezone

from . import coverage, finding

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
APPROVAL_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{7,127}\Z")
# OCSF severity_id: 0=Unknown, 1=Info, 2=Low, 3=Medium, 4=High, 5=Critical, 6=Fatal, 99=Other
OCSF_SEVERITY_MAP = {0: 0, 1: 2, 2: 4, 3: 6, 4: 8, 5: 10, 6: 12, 99: 1}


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


def _hash_entity(key, kind, value):
    """Keyed pseudonym for an IP, host or user. An unkeyed hash of an IPv4 address or a short host name
    can be reversed by trying every candidate, so the key is random per run and never leaves the process."""
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    text = str(value).strip().lower()
    if not text:
        return None
    return hmac.new(key, f"{kind}:{text}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def _first_entity(key, kind, *candidates):
    for cand in candidates:
        hashed = _hash_entity(key, kind, cand)
        if hashed is not None:
            return hashed
    return None


def _nested_get(obj, *keys):
    cur = obj
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _extract_alert(source, obj, key):
    if source == "wazuh":
        rule = finding.object_at(obj.get("rule") or {})
        rid = str(rule.get("id", "unknown"))
        rid = rid if finding.TOKEN.fullmatch(rid) else "unknown"
        lvl = rule.get("level")
        sev = int(lvl) if isinstance(lvl, int) and not isinstance(lvl, bool) else 0
        mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
        techs = [t for t in (mitre.get("id") or []) if isinstance(t, str) and TECH_RE.fullmatch(t)]
        target = _first_entity(
            key, "target",
            _nested_get(obj, "agent", "id"),
            _nested_get(obj, "agent", "name"),
            _nested_get(obj, "data", "dstip"),
        )
        actor = _first_entity(
            key, "source",
            _nested_get(obj, "data", "srcip"),
            _nested_get(obj, "data", "srcuser"),
        )
        return rid, sev, techs, _bucket_15m(obj.get("timestamp")), target, actor

    if source == "suricata":
        alert = finding.object_at(obj.get("alert") or {})
        sid = str(alert.get("signature_id", "unknown"))
        sid = sid if finding.TOKEN.fullmatch(sid) else "unknown"
        sev_raw = alert.get("severity")
        sev = (4 - sev_raw) * 3 if isinstance(sev_raw, int) and 1 <= sev_raw <= 3 else 0
        cat = str(alert.get("category", ""))
        techs = TECH_RE.findall(cat)
        target = _first_entity(key, "target", obj.get("dest_ip"), obj.get("host"))
        actor = _first_entity(key, "source", obj.get("src_ip"))
        return sid, sev, techs, _bucket_15m(obj.get("timestamp")), target, actor

    # OCSF Detection Finding
    finding_info = obj.get("finding_info") if isinstance(obj.get("finding_info"), dict) else {}
    uid = str(finding_info.get("uid") or obj.get("class_uid") or "ocsf-event")
    uid = uid if finding.TOKEN.fullmatch(uid) else "ocsf-event"
    sev_id = obj.get("severity_id")
    sev = OCSF_SEVERITY_MAP.get(sev_id, 0) if isinstance(sev_id, int) and not isinstance(sev_id, bool) else 0
    techs = []
    for atk in obj.get("attacks") or []:
        if isinstance(atk, dict):
            tech = atk.get("technique")
            if isinstance(tech, dict) and isinstance(tech.get("uid"), str) and TECH_RE.fullmatch(tech["uid"]):
                techs.append(tech["uid"])
    target = _first_entity(
        key, "target",
        _nested_get(obj, "device", "uid"),
        _nested_get(obj, "device", "hostname"),
        _nested_get(obj, "device", "ip"),
        _nested_get(obj, "dst_endpoint", "uid"),
        _nested_get(obj, "dst_endpoint", "hostname"),
        _nested_get(obj, "dst_endpoint", "ip"),
    )
    actor = _first_entity(
        key, "source",
        _nested_get(obj, "src_endpoint", "ip"),
        _nested_get(obj, "src_endpoint", "hostname"),
        _nested_get(obj, "actor", "user", "uid"),
        _nested_get(obj, "actor", "user", "name"),
    )
    ts = obj.get("time_dt") or obj.get("time")
    ts_str = ts if isinstance(ts, str) else None
    return uid, sev, techs, _bucket_15m(ts_str), target, actor


def _spread_label(distinct_targets):
    if distinct_targets == 0:
        return "unknown-target"
    if distinct_targets == 1:
        return "single-target"
    if distinct_targets < 10:
        return "multi-target"
    return "wide-spread"


def fuse_alerts(source, raw):
    """Deduplicate and cluster JSONL SOC alerts into bounded investigation cases with entity spread."""
    if source not in SOURCES:
        raise ValueError(f"Unsupported SOC source {source!r}. Choose from: {', '.join(SOURCES)}")
    if len(raw) > MAX_BYTES:
        raise ValueError("SOC alert export exceeds 2 MiB")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("Alert export must be UTF-8")
    text = raw.decode("utf-8-sig")
    run_key = secrets.token_bytes(32)  # pseudonyms are comparable within this report only

    clusters = {}
    raw_count = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        obj = finding.object_at(json.loads(line, object_pairs_hook=finding.unique_fields))
        raw_count += 1
        rid, sev, techs, window, target_hash, source_hash = _extract_alert(source, obj, run_key)
        tech_key = tuple(sorted(set(techs)))
        key = (window, rid, tech_key)
        bucket = clusters.setdefault(key, {
            "window_15m": window,
            "rule_id": rid,
            "mitre_techniques": list(tech_key),
            "alert_count": 0,
            "max_severity": 0,
            "sample_lines": [],
            "_targets": set(),
            "_sources": set(),
        })
        bucket["alert_count"] += 1
        bucket["max_severity"] = max(bucket["max_severity"], sev)
        if target_hash is not None:
            bucket["_targets"].add(target_hash)
        if source_hash is not None:
            bucket["_sources"].add(source_hash)
        if len(bucket["sample_lines"]) < 10:
            bucket["sample_lines"].append(number)

    finalized = []
    for bucket in clusters.values():
        targets = bucket.pop("_targets")
        sources = bucket.pop("_sources")
        bucket["distinct_targets"] = len(targets)
        bucket["distinct_sources"] = len(sources)
        bucket["spread"] = _spread_label(len(targets))
        bucket["target_entity_hashes"] = sorted(targets)[:10]
        finalized.append(bucket)

    cases = sorted(
        finalized,
        key=lambda c: (-c["max_severity"], -c["distinct_targets"], -c["alert_count"], c["window_15m"], c["rule_id"]),
    )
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
        "entity_pseudonyms": "hmac-sha256-per-run-key",
        "cases": cases,
        "basis": "Deterministic 15-minute rule/technique fusion over supplied JSONL alerts with per-run keyed "
                 "HMAC-SHA-256 entity pseudonyms and target-spread counts. Pseudonyms compare only within one "
                 "report and cannot be reversed by trying candidate IPs or host names. Omits raw IPs, hostnames, "
                 "usernames, and payloads.",
    }


def _valid_approval_ref(ref):
    if not isinstance(ref, str) or not APPROVAL_REF_RE.fullmatch(ref):
        return False
    if not any(sep in ref for sep in ("-", "_", ":", "/")):
        return False
    if not any(ch.isdigit() for ch in ref):
        return False
    if len(set(ref.lower())) < 4:
        return False
    return True


def compute_step_hash(step):
    """Compute canonical SHA-256 digest of a workflow run step."""
    canonical = {
        "step_id": step["step_id"],
        "role": step["role"],
        "action_class": step["action_class"],
        "input_sha256s": sorted(step.get("input_sha256s") or []),
        "prev_step_sha256": step.get("prev_step_sha256"),
        "human_approval_ref": step.get("human_approval_ref"),
    }
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def verify_workflow_ledger(raw, artifacts=(), *, expected_head_sha256=None):
    """Check hash-chain consistency, optional external head anchor, approval refs, and input freshness."""
    if expected_head_sha256 is not None:
        if not isinstance(expected_head_sha256, str) or not finding.DIGEST.fullmatch(expected_head_sha256):
            raise ValueError("expected_head_sha256 must be a 64-character lowercase SHA-256 hex digest")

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
    head_sha256 = None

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
        head_sha256 = recorded_hash

        approval_ref = step.get("human_approval_ref")
        approval_ok = True
        if action in GATED_ACTIONS:
            if not _valid_approval_ref(approval_ref):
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

    head_matched = (expected_head_sha256 is not None and head_sha256 == expected_head_sha256)
    if not chain_valid:
        verdict = "broken-chain"
    elif expected_head_sha256 is not None and not head_matched:
        verdict = "head-mismatch"
    elif unapproved_steps:
        verdict = "blocked-invalid-approval"
    elif stale_steps:
        verdict = "stale-inputs"
    elif expected_head_sha256 is not None:
        verdict = "head-anchored-consistent"
    else:
        verdict = "chain-consistent-unsigned"

    return {
        "schema": WORKFLOW_OUT_SCHEMA,
        "revision": revision,
        "ledger_sha256": hashlib.sha256(raw).hexdigest(),
        "head_sha256": head_sha256,
        "head_anchored": expected_head_sha256 is not None,
        "step_count": len(checked_steps),
        "chain_valid": chain_valid,
        "verdict": verdict,
        "stale_steps": stale_steps,
        "unapproved_steps": unapproved_steps,
        "steps": checked_steps,
        "basis": "Checks internal SHA-256 link consistency, structured approval reference format, and supplied "
                 "artifact digests. Without --expected-head from an external store, a rewritten file with "
                 "recomputed hashes remains internally consistent and unsigned.",
    }
