---
id: "detection-sigma-logsource-validation"
domain: "detection"
title: "Sigma logsource and backend validation"
source_url: "https://sigmahq.io/docs/basics/rules.html"
language: "en"
cwe_ids: []
owasp_ids: ["A09:2025"]
asvs_chapters: []
attack_ids: []
review_status: "editorial"
sha256: "bc6537fbcb1d9122b8c42a2b1c7d7e0d1e812fc742bdc1a826e3eec3b68018de"
---
# Sigma logsource and backend validation

## Control objective

Record the Sigma rule ID and revision, intended logsource, field mappings, backend, and parser versions. Treat a match on a demonstration fixture as evidence for that mapping and revision. Validate the translation separately on each backend used by the review. Documented false-positive scenarios guide analyst triage and require explicit predicates if they should affect execution.

## Verification

Use at least three synthetic records: expected match, legitimate activity, and a missing or mismapped required field. For a temporal rule, include records on both sides of its declared time boundary and a duplicate delivery. Check whether collection and the transformed query preserve the expected behavior. Archive the rule revision, fixture hashes, expected and actual outcomes, and exposed coverage gaps.

## Review boundaries

A rule with a mature status still depends on local collection and field availability. Historical lab designs can inform the test layout. Current collectors, backend, and mappings require separate checks.

## References

- [Primary source](https://sigmahq.io/docs/basics/rules.html)
- [SigmaHQ rules](https://github.com/SigmaHQ/sigma)
- [DetectionLab maintenance notice](https://clo.ng/blog/sunsetting-detectionlab/)
