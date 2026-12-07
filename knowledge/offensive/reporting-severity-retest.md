---
id: "offensive-reporting-severity-retest"
domain: "offensive"
title: "Penetration test reporting: evidence, severity and retest"
source_url: "https://www.first.org/cvss/v4-0/specification-document"
source_version: "FIRST CVSS v4.0 / NIST SP 800-115 / PTES Reporting / OWASP Top 10:2025"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: []
related_ids: ["offensive-engagement-authorization-scope", "governance-evidence-reporting", "offensive-active-enumeration-service-discovery", "purple-roe-metrics", "detection-detection-contract"]
---
# Penetration test reporting: evidence, severity and retest

## Control objective

A test's value is realised only in the report: a finding the client can reproduce, understand and fix, with a severity they can trust and a retest that proves it closed. The report is also the audit record for an authorized engagement. The failure modes are a scanner dump dressed up as findings, severity assigned by feel, no reproduction steps, and no retest — all of which send remediation effort to the wrong places and leave real risk open. Treat each finding as a small, reproducible claim backed by evidence, scored by a published method, and tracked to closure.

## Architecture and review signals

- Findings without reproduction: no request and response, no path, no preconditions, so the client cannot confirm or fix them.
- Severity asserted with no method or vector, or copied from a scanner's base score with no environmental context (reachability, exposure, data sensitivity).
- Raw secrets, PII or full exploit payloads pasted into the report, creating a fresh exposure in the deliverable itself.
- No mapping to a standard (OWASP Top 10:2025, ASVS, CWE, ATT&CK), so findings cannot be aggregated, trended or tied to controls.
- No retest step or status tracking, so "fixed" is unverified and regressions are invisible.

## Defensive pattern

Write each finding as: title, affected asset, preconditions, minimal reproduction, impact, evidence reference, CWE/ATT&CK/OWASP mapping, remediation and status. Score with CVSS v4.0 and record the full vector, then adjust for environment explicitly rather than silently. Keep evidence minimal and safe — enough to reproduce, never a live secret or a destructive payload — and store sensitive artifacts separately from the narrative with a destruction date. Aggregate by standard so the client sees themes, not just a list. Make retest a defined phase with a pass or fail per finding and a record of the fix.

## Verification

Confirm every finding is independently reproducible from the report alone and that its severity vector is present and justified. Check that the report leaks no raw secret or PII — the toolkit's evidence tools record by location and hash, not by value. Confirm each finding carries a standard mapping so it can be counted in coverage. At retest, re-run the exact reproduction and record blocked, fixed, partially fixed or unchanged, keeping the before-and-after evidence. Tie the whole deliverable back to the engagement authorization record so the report is a complete, auditable account of an authorized test.

## Primary references

- [FIRST CVSS v4.0 specification](https://www.first.org/cvss/v4-0/specification-document)
- [NIST SP 800-115, Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- [Penetration Testing Execution Standard, Reporting](http://www.pentest-standard.org/index.php/Reporting)
- [OWASP Top 10:2025](https://owasp.org/Top10/)
- [MITRE CWE-778: Insufficient Logging](https://cwe.mitre.org/data/definitions/778.html)
