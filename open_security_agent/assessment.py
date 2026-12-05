"""Plan a defensive assessment from an owner-supplied inventory."""
import hashlib
import json
import re

from . import catalog, coverage, finding

SCHEMA = "open-security-agent/assessment-input@1"
MODES = {
    "black-box": ("contract", "observation"),
    "gray-box": ("contract", "observation", "role-matrix", "configuration", "telemetry"),
    "white-box": ("contract", "observation", "role-matrix", "configuration", "telemetry", "source"),
}
PRIORITIES = ("critical", "high", "normal")
SURFACE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
# Each area has an independent control objective and a reviewed note identifier.
GUIDANCE = {
    "application-authorization": ("Compare equivalent operations across principals and tenants.", "apis-tenant-isolation"),
    "identity-and-sessions": ("Check issuance, revocation, recovery, and existing sessions.", "identidade-authn-mfa-recovery"),
    "input-and-output": ("Trace data to its actual parser, storage, and rendering contexts.", "web-xss"),
    "business-logic": ("Verify allowed and disallowed state transitions, including retries.", "apis-business-logic-race-conditions"),
    "dependencies": ("Identify build inputs, their origin, and their deployed versions.", "supply-chain-provenance-sbom"),
    "secrets": ("Review credential access, rotation, and redaction.", "supply-chain-ci-segredos"),
    "infrastructure": ("Compare configuration, effective permissions, and deployment defaults.", "cloud-identity-decision"),
    "runtime": ("Bind observations to one deployment revision and expected control behavior.", "pesquisa-environment-parity"),
    "data-and-privacy": ("Check ownership at export, retention, and deletion boundaries.", "dados-export-lifecycle"),
    "ci-and-release": ("Follow authority from event and checkout to release or deployment.", "supply-chain-dependency-confusion-ci-triggers"),
    "agents-and-integrations": ("Verify that retrieved content cannot grant tool authority.", "ia-retrieval-authority"),
    "monitoring": ("Define observable signals and missing-telemetry behavior.", "deteccao-detection-contract"),
    "resilience": ("Check bounded work, failure handling, and recovery.", "fundamentos-reliability"),
}


def unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("Duplicate assessment JSON field")
        fields[key] = value
    return fields


def plan(db, raw):
    if len(raw) > 256 * 1024:
        raise ValueError("Assessment inventory exceeds 256 KiB")
    data = finding.object_at(json.loads(raw, object_pairs_hook=unique_fields))
    if set(data) != {"schema", "revision", "mode", "surfaces"} or data["schema"] != SCHEMA:
        raise ValueError(f"Expected {SCHEMA} with revision, mode, and surfaces")
    revision = data["revision"]
    mode = data["mode"]
    if not isinstance(revision, str) or not coverage.ID.fullmatch(revision):
        raise ValueError("Expected a bounded revision identifier")
    if not isinstance(mode, str) or mode not in MODES:
        raise ValueError("Unknown assessment mode")
    surfaces = finding.array_at(data["surfaces"])
    if len(surfaces) > 64:
        raise ValueError("At most 64 surfaces per assessment")
    items = []
    seen = set()
    for index, value in enumerate(surfaces):
        item = finding.object_at(value)
        if set(item) != {"id", "area", "priority", "artifacts"}:
            raise ValueError("Surface fields are id, area, priority, and artifacts")
        key, area, priority = item["id"], item["area"], item["priority"]
        if not isinstance(key, str) or not SURFACE_ID.fullmatch(key) or key in seen:
            raise ValueError("Invalid or duplicate surface identifier")
        if not isinstance(area, str) or area not in GUIDANCE or priority not in PRIORITIES:
            raise ValueError("Unknown area or priority")
        artifacts = finding.array_at(item["artifacts"])
        if len(artifacts) > 8:
            raise ValueError("At most eight artifact references per surface")
        kinds = set()
        for artifact in artifacts:
            ref = finding.object_at(artifact)
            if set(ref) != {"kind", "sha256", "pointer"} or ref["kind"] not in MODES[mode]:
                raise ValueError("Artifact kind is outside the selected assessment mode")
            coverage.validate_evidence([{name: ref[name] for name in ("sha256", "pointer")}])
            kinds.add(ref["kind"])
        seen.add(key)
        items.append({"id": key, "area": area, "priority": priority, "artifact_kinds": sorted(kinds),
                      "state": "pending" if kinds else "needs-evidence",
                      "control_objective": GUIDANCE[area][0], "inventory_pointer": f"/surfaces/{index}"})

    items.sort(key=lambda row: (PRIORITIES.index(row["priority"]), row["id"]))
    areas = list(dict.fromkeys(row["area"] for row in items))
    return {
        "schema": "open-security-agent/assessment-plan@1",
        "revision": revision,
        "mode": mode,
        "inventory_sha256": hashlib.sha256(raw).hexdigest(),
        "surfaces": items,
        "undeclared_areas": sorted(GUIDANCE.keys() - set(areas)),
        "context": [{"area": area, "note": catalog.cited_note(db, GUIDANCE[area][1])} for area in areas],
        "handoffs": ["red", "security-review", "yellow", "blue", "security-builder", "purple", "orange", "green"],
        "basis": "Owner-declared scope. Artifact references are unverified. Catalog context is background, not finding evidence.",
    }
