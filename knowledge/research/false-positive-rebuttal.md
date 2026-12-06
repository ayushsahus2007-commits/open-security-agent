---
id: "research-false-positive-rebuttal"
domain: "research"
title: "False-positive rebuttal and control evidence"
source_url: "https://asvs.owasp.org/"
language: "en"
cwe_ids: []
owasp_ids: []
asvs_chapters: []
attack_ids: []
review_status: "editorial"
sha256: "27bdf93791487684c4bd4f81a4dc3f5a79fb811e8edc467f24400fc495c619c2"
---
# False-positive rebuttal and control evidence

## Review objective

A pattern match is a candidate. Establish the actual caller, control boundary, and effect at the reviewed revision. A framework feature is applicable only if the deployed entry point enables it and the inputs pass through it in the expected representation. Reopen aliases, background jobs, and recovery code when they each implement the same business operation.

## Verification

Record the candidate, the strongest alternative explanation, and the artifact that would discriminate between them. In a benign fixture, assert expected allow and deny outcomes using synthetic identities. Keep a negative baseline with the protection enabled to catch false alarms. Use a separate verifier when available and record whether their conclusion is supported, contradicted, or unresolved. Retain the reason for a dismissal so the claim can be reconsidered if configuration drifts.

## Reporting

Make the public finding target-neutral. Retain precise revision and evidence locators in the private audit record. An unavailable artifact or absent trace leaves the claim unresolved. Deduplicate candidates with demonstrated shared enforcement and root cause while preserving the evidence and affected surfaces.

## References

- [Primary guidance](https://asvs.owasp.org/)
- [PYA verification conventions](https://github.com/AgriciDaniel/pya)
- [OWASP skill rubric](https://github.com/agamm/claude-code-owasp)
- [Cloudflare validation and reporting](https://github.com/cloudflare/security-audit-skill/blob/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8/skills/security-audit/VALIDATION-AND-REPORTING.md)
