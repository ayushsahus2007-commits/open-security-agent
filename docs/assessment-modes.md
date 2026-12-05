# Black-box, gray-box, and white-box review

Select the mode by the evidence the project owner can provide. Each mode runs the same review workflow with different inputs.

| Mode | Accepted artifact kinds | What Red can conclude |
| --- | --- | --- |
| Black-box | Contract and supplied observation | Whether the observation matches an externally visible control expectation. Internal enforcement stays unresolved. |
| Gray-box | Black-box evidence plus role matrix, configuration, and telemetry | Whether declared roles and effective settings agree with the observed decisions. Source paths stay unresolved. |
| White-box | Gray-box evidence plus local source | Whether the named revision enforces the property across its callers and state transitions. Runtime conclusions still need runtime evidence. |

## Phase 0 inventory

Use the owner's service inventory, interface contracts, release notes, and deployment or source artifacts appropriate to the selected mode. List principal, operation, protected asset, authority boundary, owner, and expected outcome in your local review record. Include migrations, background workflows, recovery paths, data exports, and changing deployment configuration. Keep the record private.

Create a compact machine-readable inventory from [the synthetic example](../examples/assessment-inventory.json). Use an opaque surface ID and one [coverage area](defensive-coverage.md) per entry. For each supplied artifact, record a kind, SHA-256, and JSON pointer into a private evidence manifest. Add a second entry when a surface spans two control areas. State review priorities as `critical`, `high`, or `normal`. Priority is set by the owner or reviewer and carries no finding severity.

```bash
python -m open_security_agent assessment-plan assessment-inventory.json --scope examples
```

A client can call the local MCP tool `assessment_plan` with the same JSON. The tool validates the selected mode, lists undeclared areas, and ranks declared surfaces by their supplied importance. Entries are `pending` or `needs-evidence`. It validates artifact references structurally and reads the bundled catalog. The inventory has no network target, credential, or command field.

## Check cited evidence

Use `verify-assessment` with the exact JSON bytes referenced by the inventory. The MCP tool `verify_assessment` accepts the inventory and up to eight inline JSON documents. Each document is limited to 512 KiB.

```bash
python -m open_security_agent verify-assessment assessment-inventory.json \
  --artifact assessment-artifact.json --scope examples
```

The result distinguishes `verified-reference`, `missing-document`, `missing-pointer`, and `invalid-document`. It identifies each reference by its inventory position and omits the pointed-to value. A verified reference establishes document identity and pointer existence. Security Review still decides whether the evidence supports the claim.

## Retrieval and review handoff

Each declared area selects a curated catalog article. Authorization, input handling, dependencies, and agent integrations also receive a supporting note. The packet contains a bounded excerpt, section and line, source URL, CWE mappings where available, and the hash of the bundled article. The tool reopens the article and checks the hash before returning it. Use keyword search when a reviewer needs a second source. Catalog content is background material that agents may cite. It does not authorize actions and is separate from the evidence collected for the project.

1. Red expands the inventory with the owner and writes an expected control property for each high-priority surface.
2. Security Review independently reopens the original evidence, records a competing explanation, and decides `supported`, `contradicted`, or `unresolved`.
3. Yellow and Blue prepare a control and detection contract for supported findings. Security Builder prepares approved code changes and benign regression tests. Orange and Green prepare development and rollout guidance.
4. Purple compares the same property at the before and after revisions. Red reports missing evidence, unsupported surfaces, and risks that remain after the change.

Reopen the inventory after changes to interfaces, identity, data handling, or deployment defaults. Keep an explicit record of coverage gaps, including those caused by unavailable test environments or configuration.

[OWASP ASVS](https://asvs.owasp.org/) · [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final) · [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill)
