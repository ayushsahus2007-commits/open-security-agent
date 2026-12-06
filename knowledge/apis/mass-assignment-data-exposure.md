---
id: "apis-mass-assignment-data-exposure"
domain: "apis"
title: "Mass assignment, excessive data exposure and API inventory drift"
source_url: "https://owasp.org/API-Security/"
source_version: "OWASP API Top 10 2023 (API1/API3/API5/API9)"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-915", "CWE-200", "CWE-639", "CWE-862"]
owasp_ids: ["A01:2025", "A08:2025"]
asvs_chapters: ["V8", "V15"]
attack_ids: []
related_ids: ["apis-object-and-function-authorization", "web-deserialization-prototype-pollution"]
---
# Mass assignment, excessive data exposure and API inventory drift

## Control objective

Broken Object Property Level Authorization (OWASP API3) and Improper Inventory Management (API9) allow callers to overwrite privileged fields (such as `role`, `is_admin`, `tenant_id`, `balance`, or `subscription_tier`), read internal attributes leaked by raw ORM serialization, or reach deprecated/shadow endpoints lacking current authorization middleware.

## Architecture and review signals

- Controllers passing `req.body`, `request.json`, or `**kwargs` directly into ORM model constructors or `.update()` calls without an explicit allowlist DTO.
- API responses returning raw database entities (`return user` or `model.to_dict()`) that expose password hashes, MFA secrets, internal flags, or other tenants' metadata.
- Legacy API versions (`/v1/`, `/beta/`, `/internal/`) or auto-generated admin/debug routes still mounted in production without matching authz, rate limits, or schema validation.

## Defensive pattern

Define explicit input schemas (DTOs/Pydantic/Zod) that whitelist only user-mutable fields and reject or strip unknown properties (`extra="forbid"`). Define explicit output serializer schemas per caller role rather than filtering sensitive keys on a deny-list. Maintain a versioned API route inventory (OpenAPI/router manifest) in CI and retire or gate deprecated versions at the gateway and application layers.

## Verification

Write regression tests submitting an extra privileged field (e.g., `{"display_name": "Alice", "role": "admin", "tenant_id": "other"}`) on profile creation and update endpoints, asserting that privileged attributes remain unchanged or the request is rejected. Inspect serialized responses against an explicit allowed-field assertion.

## Primary references

- [OWASP API3:2023 Broken Object Property Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)
- [MITRE CWE-915](https://cwe.mitre.org/data/definitions/915.html)
- [MITRE CWE-200](https://cwe.mitre.org/data/definitions/200.html)
