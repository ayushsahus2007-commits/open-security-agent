---
id: "governance-evidence-reporting"
title: "Residual risk reports, retests and coverage metrics"
domain: "governance"
subdomain: "evidence-reporting"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["governance-cve-prioritization"]
cwe_ids: []
attack_ids: []
language: "en"
sha256: "e2539f900c631a1d9eff656d126d72ec3cf4ef70191b2a3447cd2ea418d30e76"
---
# Residual risk reports, retests and coverage metrics

## Technical overview and architecture

A finding associates violated property, evidence, contextual impact, correction and acceptance test. Exception records decision and validity.

## Prerequisites

List scope, versions, owners, evidence, completion criteria and validation window.

## Invariants and trust boundaries

The metric needs denominator, eligibility class, window and rule for inconclusive cases. Each retest connects build, configuration and result.

## Failure classes, evidence, and false positives

Counting closed tickets can hide regressions. Evidence of configuration indicates intent while test evidence measures observed behavior.

## Authorized assessment and evidence interpretation

Use synthetic report from two environments, evidence IDs and positive, negative and incomplete retest. Differentiate observed and maintenance status.

## Mitigation, contextual impact, and retesting

Set SLA, responsible, test and criterion of reopening by finding. Version risk decision and review date. Evaluate the impact by the asset, the effective authority and the observable condition described in the analysis.

## Limitations and open questions

Concluding reduced risk requires evidence consistent with boundaries and threats. Unknown populations require undetermined coverage.

## Primary references

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [Additional reference](https://www.first.org/epss/how-it-works.html)
- [Additional reference](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## Related article

- [Prioritization with CVE, CWE, CVSS, EPSS and KEV](cve-prioritization.md)
