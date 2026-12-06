---
id: "governance-evidence-reporting"
domain: "governance"
title: "Residual risk reports, retests and coverage metrics"
source_url: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"
source_version: "NIST SP 800-53 Rev. 5 (CA-2, CA-5, CA-7, RA-5, SI-2) / NIST SP 800-115 / NIST SP 800-55 Vol. 1"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: []
owasp_ids: []
asvs_chapters: []
attack_ids: []
related_ids: ["governance-vulnerability-triage", "governance-cve-prioritization", "web-wstg-control-evidence", "research-false-positive-rebuttal"]
---
# Residual risk reports, retests and coverage metrics

## Control objective

A report that says "12 of 14 issues fixed" without stating what was tested, on which build, and what was never looked at gives the reader false assurance. The costs are regressions reopened in production, accepted risks that nobody reviews again, and coverage claims that cannot be reproduced. Inventory the scope definition, the finding records, the retest results, the exception register and the formula behind every metric the report shows.

## Architecture and review signals

- Findings closed on ticket status or a developer comment, with no retest bound to a commit SHA, image digest or configuration version.
- Evidence that shows a setting (a policy file, a screenshot of a console) presented as proof of behavior. Configuration shows intent; only a test shows what the system does.
- Coverage percentages with no denominator: the number of endpoints, roles, hosts or controls in scope is missing, or untested items are counted as passing.
- Three outcomes collapsed into two. "Not tested" and "inconclusive" reported as "pass".
- Risk acceptances with no named owner, no expiry date and no compensating control.
- Severity changed between draft and final with no recorded reason, or residual risk stated without the control it depends on.
- Retests that repeat only the original request, so a variant of the same root cause still works.

## Defensive pattern

Give every finding a stable ID and five fields: the violated property, the reproduction evidence with timestamp and environment, the affected build, the fix reference, and an acceptance test that fails before the fix and passes after. A retest record names the build and configuration it ran against and one of four results: fixed, not fixed, partially fixed, or not retestable. Keep open items in a plan of action and milestones as NIST SP 800-53 control CA-5 describes, with owner, due date and status, and review it on the continuous monitoring cycle (CA-7).

Define each metric as numerator, denominator, eligibility rule and time window, following NIST SP 800-55. Report coverage as tested, not tested and not applicable against the scoped population, and report unknown populations as unknown. An exception carries an owner, a justification, a compensating control, an expiry date and a reopening condition. State residual risk per finding as what remains possible, under which precondition, and which control must keep working.

## Verification

Take a synthetic report for two environments and trace three findings end to end: from evidence file to build identifier, to the fix commit, to the retest result. Any broken link is a defect in the report. Recompute one coverage metric from raw data and compare with the published number. Introduce a regression in a test environment by reverting a fix and confirm the acceptance test fails and the finding reopens. Check that every exception past its expiry date appears in the open list, and that a finding marked fixed without a retest record is flagged.

## Primary references

- [NIST SP 800-53 Rev. 5, Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [NIST SP 800-115, Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- [NIST SP 800-55 Vol. 1, Measurement Guide for Information Security](https://csrc.nist.gov/pubs/sp/800/55/v1/final)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
