---
id: "deteccao-resposta-edr"
title: "Screening, containment, recovery and EDR coverage"
domain: "deteccao"
subdomain: "resposta-edr"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/61/r3/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["deteccao-sigma-qualidade"]
cwe_ids: []
attack_ids: []
language: "en"
sha256: "9f17132a2109cfba824fc92d9a666a5acfb45185bea9b40715fb38336cd68190"
---
# Screening, containment, recovery and EDR coverage

## Technical overview and architecture

Screening converts alert into hypothesis, containment reduces impact and recovery checks service and security status. EDR provides observations restricted to what it collected.

## Prerequisites

 Raise sensors, responsible team, SLA, service impact, identity telemetry and incident criteria.

## Invariants and trust boundaries

 Each action needs owner, firing condition, evidence and record. EDR data, SIEM and identity need temporal reference and host.

## Failure classes, evidence, and false positives

 Update service can generate incident-like signals. Sensors missing in endpoint subset create false negative. Incorrect dedup can merge events.

## Authorized assessment and evidence interpretation

Make tabletop with fictitious events and register the sequence of decisions, alternative hypothesis and dependencies for recovery.

## Mitigation, contextual impact, and retesting

Use proportional containment and test restoration procedure. Measure time to evidence, time to screening and recovery quality. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

 Clock deviation, retention and gaps change the interpretation. NIST SP 800-61r3 links response to CSF 2.0.

## Primary references

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

## Related article

- [Sigma, SIEM and telemetry quality](sigma-qualidade.md)
