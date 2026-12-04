---
id: "purple-controle-contramedidas"
title: "ATT&CK and D3FEND mapping for control engineering"
domain: "purple"
subdomain: "controle-contramedidas"
source_id: "d3fend"
source_url: "https://d3fend.mitre.org/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["purple-roe-metricas"]
cwe_ids: []
attack_ids: []
language: "en"
sha256: "73343568da2dc1d51281dc106b593593b93f259358ae60e0b63069d0c3aa5580"
---
# ATT&CK and D3FEND mapping for control engineering

## Technical overview and architecture

ATT&CK organizes opposing behavior. D3FEND organizes countermeasures and digital artifacts. Defense layer links control, implementation and observability.

## Prerequisites

Get coverage goals and inventory of countermeasures, components, and data sources.

## Invariants and trust boundaries

 Taxonomic relationship is hypothesis, with validation by telemetry observed and negative. Preserves versions, IDs and granularity.

## Failure classes, evidence, and false positives

 Tactical level mappings can hide subbehaviours. Control installed without log coverage has uncertain effectiveness.

## Authorized assessment and evidence interpretation

Use synthetic evidence matrix. Differentiate expected event, alertness, human action, and evidence of containment.

## Mitigation, contextual impact, and retesting

 Define metric with denominator, for example eligible cases with sensor, rule and verifiable screening. Retest after parser review. Evaluate the impact by the asset, the effective authority and the observable condition described in the analysis.

## Limitations and open questions

 Compliance or presence of a tool is a partial evidence. Exclusions must remain in the denominator or have explicit justification.

## Primary references

- [Primary reference](https://d3fend.mitre.org/)

## Related article

- [Purple Team, rules of engagement and telemetry contract](roe-metricas.md)
