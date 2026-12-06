---
id: "research-root-cause"
domain: "research"
title: "Code review and root-cause analysis for remediation"
source_url: "https://cwe.mitre.org/documents/cwe_usage/guidance.html"
source_version: "MITRE CVE to CWE Root Cause Mapping Guidance / CWE 5.0 / Google Project Zero root cause analyses / CERT Guide to Coordinated Vulnerability Disclosure"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-190", "CWE-787", "CWE-416"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V15"]
attack_ids: []
related_ids: ["research-diagnostics", "research-false-positive-rebuttal", "governance-vulnerability-triage", "research-threat-modeling-architecture-review"]
---
# Code review and root-cause analysis for remediation

## Control objective

A vulnerability report describes a symptom: a crash, an unexpected read, an unauthorised action. The root cause is the first point where program state breaks a property later code relies on, such as a length never checked, an object freed while still referenced, or an authorization decision made on unverified input. Fixes written against the symptom block the reported input and leave the cause in place, so a variant reaches the same state by another path. Inventory the entry points that reach the faulty code, the violated invariant, every caller of the affected function, and the released versions that contain it.

## Architecture and review signals

- A patch that adds a check at the crash site or filters one input pattern, with no statement of which invariant failed.
- Fixes applied in one caller while sibling callers or alternative parsers reach the same sink unchecked.
- Bug records mapped to a broad CWE. MITRE's root cause mapping guidance prefers Base and Variant level entries; `CWE-20` and `CWE-119` are marked discouraged for mapping. A precise chain reads `CWE-190` (integer overflow in a size calculation) leading to `CWE-787` (out-of-bounds write).
- No regression test that fails before the fix and passes after it.
- Security fixes mixed with refactoring in one commit, which hides the corrective change.
- The same defect class recurring in a component, such as repeated use-after-free in one object lifecycle, which points to a design cause.

## Defensive pattern

Trace the failure backwards from the sink: effect, decision, transformation, entry. Write the root cause as one sentence that names the invariant, where it should hold and why it did not. Map it to the most specific CWE the evidence supports, as a chain when one weakness enables another. Fix at the point that owns the invariant, preferably in one shared function or type that every caller must use.

Then do variant analysis: search the code base for the same pattern (same API, same arithmetic, same lifecycle) with grep, a semantic query or a static analyzer rule, and fix or rule out each hit. Add the minimal reproducer as a regression test and to the fuzzer seed corpus. Keep the security commit small and separate, and check each maintained branch for the affected code. Follow coordinated disclosure: agree dates with the reporter and release the fix and advisory together.

## Verification

In a test checkout, confirm the regression test fails on the parent commit of the fix and passes on the fix, under the relevant sanitizer where memory is involved. Write two or three variant inputs that reach the same invariant by another route (another caller, another encoding, a boundary value) and confirm each is rejected. Re-run the variant search and record zero unresolved hits. Run the same tests on each supported branch with the backported fix.

## Primary references

- [MITRE CVE to CWE Root Cause Mapping Guidance](https://cwe.mitre.org/documents/cwe_usage/guidance.html)
- [MITRE CWE mapping examples](https://cwe.mitre.org/documents/cwe_usage/mapping_examples.html)
- [Google Project Zero: Root Cause Analyses, 0-days In-the-Wild](https://googleprojectzero.github.io/0days-in-the-wild/rca.html)
- [CERT Guide to Coordinated Vulnerability Disclosure](https://certcc.github.io/CERT-Guide-to-CVD/)
- [CWE Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/)
