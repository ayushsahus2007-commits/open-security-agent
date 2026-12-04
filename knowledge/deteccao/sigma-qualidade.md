---
id: "deteccao-sigma-qualidade"
title: "Sigma, SIEM and telemetry quality"
domain: "deteccao"
subdomain: "sigma-qualidade"
source_id: "sigma"
source_url: "https://github.com/SigmaHQ/sigma-specification"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["deteccao-resposta-edr"]
cwe_ids: ["CWE-778"]
attack_ids: []
language: "en"
sha256: "37fbdf2e9a11992aae22f567c94f9b0df856f5c6aa95add8d1a9df5aac5bddcc"
---
# Sigma, SIEM and telemetry quality

## Technical overview and architecture

Sensors send events to the collector, which normalizes and delivers to the detection mechanism. Sigma formalizes selection, condition and parts of the contract; conversion materializes specific query.

## Prerequisites

Logsource inventory, real fields, transformations, timezone, backend versions, retention and legitimate event features.

## Invariants and trust boundaries

Fields and types need to match logsource. Null, missing field and empty string deserve separate tests. Event and ingestion timestamp have different roles.

## Failure classes, evidence, and false positives

Delay, duplicity, inconsistent parser and legitimate administrative process generate misleading alerts. Backend change changes query equivalence.

## Authorized assessment and evidence interpretation

Test rule with positive, negative, duplicated and delayed synthetic events. Compare converted query and conceptual predicate. Disclose observed confusion matrix.

## Mitigation, contextual impact, and retesting

Versione maps and rules, measure event loss and adjust windows by actual delay. Retest with legitimate independent sample and preserve track. Evaluate the impact by asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

Aggregated accuracy depends on prevalence. Absence of alert requires proof of intake and coverage.

## Primary references

- [Primary reference](https://github.com/SigmaHQ/sigma-specification)

## Related article

- [Screening, containment, recovery and EDR coverage](resposta-edr.md)
