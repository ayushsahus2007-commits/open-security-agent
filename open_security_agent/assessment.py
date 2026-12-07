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
MAX_ARTIFACTS = 8
MAX_ARTIFACT_BYTES = 512 * 1024
PRIORITIES = ("critical", "high", "normal")
SURFACE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
# Each area has an independent control objective and a reviewed note identifier.
GUIDANCE = {
    "application-authorization": ("Compare equivalent operations across principals and tenants.", "apis-tenant-isolation"),
    "identity-and-sessions": ("Check issuance, revocation, recovery, and existing sessions.", "identity-authn-mfa-recovery"),
    "input-and-output": ("Trace data to its actual parser, storage, and rendering contexts.", "web-xss"),
    "business-logic": ("Verify allowed and disallowed state transitions, including retries.", "apis-business-logic-race-conditions"),
    "dependencies": ("Identify build inputs, their origin, and their deployed versions.", "supply-chain-provenance-sbom"),
    "secrets": ("Review credential access, rotation, and redaction.", "supply-chain-ci-secrets"),
    "infrastructure": ("Compare configuration, effective permissions, and deployment defaults.", "cloud-identity-decision"),
    "runtime": ("Bind observations to one deployment revision and expected control behavior.", "research-environment-parity"),
    "cryptography": ("Inventory asymmetric cryptography and check for hybrid or post-quantum key exchange.", "cryptography-post-quantum-migration"),
    "data-and-privacy": ("Check ownership at export, retention, and deletion boundaries.", "data-export-lifecycle"),
    "ci-and-release": ("Follow authority from event and checkout to release or deployment.", "supply-chain-dependency-confusion-ci-triggers"),
    "agents-and-integrations": ("Verify that retrieved content cannot grant tool authority.", "ai-retrieval-authority"),
    "monitoring": ("Define observable signals and missing-telemetry behavior.", "detection-detection-contract"),
    "resilience": ("Check bounded work, failure handling, and recovery.", "foundations-reliability"),
}


SUPPORTING_NOTES = {
    "input-and-output": "research-false-positive-rebuttal",
    "application-authorization": "research-false-positive-rebuttal",
    "dependencies": "supply-chain-advisory-freshness",
    "cryptography": "cryptography-crypto-agility-inventory",
    "agents-and-integrations": "ai-pre-execution-trust",
    "identity-and-sessions": "identity-effective-privilege-evidence",
    "monitoring": "detection-soc-telemetry-evidence",
    "runtime": "web-wstg-control-evidence",
}


def unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("Duplicate assessment JSON field")
        fields[key] = value
    return fields


def validated_inventory(raw):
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

    return data, items


def plan(db, raw):
    data, items = validated_inventory(raw)
    items.sort(key=lambda row: (PRIORITIES.index(row["priority"]), row["id"]))
    areas = list(dict.fromkeys(row["area"] for row in items))
    contexts = []
    for area in areas:
        context = {"area": area, "note": catalog.cited_note(db, GUIDANCE[area][1])}
        if area in SUPPORTING_NOTES:
            context["supporting_note"] = catalog.cited_note(db, SUPPORTING_NOTES[area])
        contexts.append(context)
    return {
        "schema": "open-security-agent/assessment-plan@1",
        "revision": data["revision"],
        "mode": data["mode"],
        "inventory_sha256": hashlib.sha256(raw).hexdigest(),
        "surfaces": items,
        "undeclared_areas": sorted(GUIDANCE.keys() - set(areas)),
        "context": contexts,
        "handoffs": ["red", "security-review", "yellow", "blue", "security-builder", "purple", "orange", "green"],
        "basis": "Owner-declared scope. Artifact references are unverified. Catalog context is background, not finding evidence.",
    }


def pointer_exists(document, pointer):
    for part in pointer.split("/")[1:]:
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(document, dict) and key in document:
            document = document[key]
        elif isinstance(document, list) and re.fullmatch(r"0|[1-9][0-9]{0,5}", key) and int(key) < len(document):
            document = document[int(key)]
        else:
            return False
    return True


def invalid_constant(_value):
    raise ValueError("Non-standard JSON constant")


def evidence_documents(artifacts):
    """Index bounded JSON documents by their exact byte digest, retaining invalid document status."""
    if len(artifacts) > MAX_ARTIFACTS or any(len(raw) > MAX_ARTIFACT_BYTES for raw in artifacts):
        raise ValueError("Supply at most eight evidence documents of at most 512 KiB each")
    by_hash = {}
    invalid = set()
    for raw in artifacts:
        digest = hashlib.sha256(raw).hexdigest()
        try:
            by_hash[digest] = json.loads(raw, object_pairs_hook=unique_fields, parse_constant=invalid_constant)
        except (ValueError, RecursionError):
            invalid.add(digest)
    return by_hash, invalid


def reference_state(documents, ref):
    by_hash, invalid = documents
    digest = ref["sha256"]
    if digest in invalid:
        return "invalid-document"
    if digest not in by_hash:
        return "missing-document"
    if not pointer_exists(by_hash[digest], ref["pointer"]):
        return "missing-pointer"
    return "verified-reference"


def verify_evidence(inventory, artifacts):
    """Check exact bytes and JSON pointers in owner-supplied evidence documents."""
    data, _ = validated_inventory(inventory)
    documents = evidence_documents(artifacts)
    results = []
    for index, surface in enumerate(data["surfaces"]):
        for ref_index, ref in enumerate(surface["artifacts"]):
            state = reference_state(documents, ref)
            results.append({"surface": surface["id"], "kind": ref["kind"], "state": state,
                            "inventory_pointer": f"/surfaces/{index}/artifacts/{ref_index}"})
    return {"schema": "open-security-agent/assessment-evidence@1",
            "revision": data["revision"], "inventory_sha256": hashlib.sha256(inventory).hexdigest(),
            "references": results,
            "surfaces_without_references": [row["id"] for row in data["surfaces"] if not row["artifacts"]],
            "basis": "Checks document identity and pointer existence. Control outcomes require independent review."}


def phase_summary(inventories, artifacts):
    """Consolidate references by owner-assigned control ID at a single revision."""
    if not 1 <= len(inventories) <= len(MODES):
        raise ValueError("Supply one inventory per available phase (one to three total)")
    documents = evidence_documents(artifacts)
    controls, phases = {}, {}
    revision = None
    for raw in inventories:
        inventory, _ = validated_inventory(raw)
        mode = inventory["mode"]
        if mode in phases or revision is not None and revision != inventory["revision"]:
            raise ValueError("Use distinct phases of the same revision")
        revision = inventory["revision"]
        rows = inventory["surfaces"]
        phases[mode] = {"declared": len(rows), "with_verified_references": 0,
                        "inventory_sha256": hashlib.sha256(raw).hexdigest()}
        for row in rows:
            control = controls.setdefault(row["id"], {"area": row["area"], "phases": {}, "references": {}})
            if control["area"] != row["area"]:
                raise ValueError("The same control ID must use the same coverage area")
            refs = row["artifacts"]
            states = []
            for ref in refs:
                key = (ref["sha256"], ref["pointer"])
                if key not in control["references"]:
                    control["references"][key] = {"sha256": key[0], "pointer": key[1],
                                                  "state": reference_state(documents, ref)}
                states.append(control["references"][key]["state"])
            supported = bool(states) and all(state == "verified-reference" for state in states)
            control["phases"][mode] = "references-verified" if supported else "evidence-gap"
            phases[mode]["with_verified_references"] += int(supported)
    for control in controls.values():
        control["references"] = list(control["references"].values())
    covered = sum(all(s == "references-verified" for s in c["phases"].values()) for c in controls.values())
    return {"schema": "open-security-agent/phase-summary@1", "revision": revision, "phases": phases,
            "missing_phases": sorted(set(MODES) - phases.keys()), "controls": controls,
            "reference_coverage": {"numerator": covered, "denominator": len(controls),
                                   "percent": round(100 * covered / len(controls), 1) if controls else None},
            "basis": "Unique declared controls with verified references in every phase declaring them / unique "
                     "declared controls. A reference establishes provenance. Reviewers decide control effectiveness."}
