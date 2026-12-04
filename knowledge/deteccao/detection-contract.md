---
id: "deteccao-detection-contract"
title: "Detection contract for portable SIEM rules"
domain: "deteccao"
subdomain: "detection-contract"
source_id: "sigma"
source_url: "https://github.com/SigmaHQ/sigma-specification"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.342987+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["deteccao-sigma-qualidade"]
cwe_ids: ["CWE-778"]
attack_ids: []
language: "en"
sha256: "51683c14b8a728fb74336511ab5b7fb9ce9049390772e5e1e6a34bfcff3ace0d"
---
# Detection contract for portable SIEM rules

## Technical overview and architecture

Treat a rule as a function of normalized events and time window. To play the result, register field mapping, parser and backend versions, clock and deduplication. SOC needs metrics for acquisition, processing, decision and sorting, because a correct rule does not compensate for loss of events prior to the mechanism.

## Prerequisites

Get a synthetic batch with host IDs, boot and event, font, sequence, moment of occurrence and ingestion. Declare time accuracy, timezone, origin of each clock and duration of the UTC window.

## Invariants, boundaries and hypotheses

- The conversion of Sigma needs to preserve the applicable predicates including absence of field and type of value.
- Late events enter according to event time policy and watermark. Delay after retention generates partial coverage and precise counting.
- The backend may have different case sensitivity and scaping semantics. Compare results per event with the reference implementation.
- A duplicate event can be collected twice or have ID reused by boot. Link dedup to the uniqueness domain.
- Separate alert delivered, alert screened and cause confirmed.

## Authorised evaluation

Set up an independent reference with at least five categories: full positive event, negative legitimate activity, missing fields, delayed and duplicated event. Register which would be eligible before sending to the collector. Compare the reference label, offline predicate evaluation, backend result and screening output. If the expected positive label was left unwarned, investigate first loss of input, parser or schema, then window, rule and delivery.

## False positives, impact, mitigation and retest

A true alert according to the rule may be false according to operational use. Set the semantic target before measuring. With rare positive class, the observed false positive rate needs to be dealt with along with the prevalence and the screening load. Keep detection where observability has coverage and explain sensor gaps. Retest with independent corpus and threaten controlled represented by synthetic events. Limit the validity for the period, version and population.

## Limitations

The formula recall = TP / (TP + FN) depends on labels, coverage and eligibility. If there are no positives, enter undefined metric. A small sample does not support inference of production performance.

## Primary references

- [Sigma Specification](https://github.com/SigmaHQ/sigma-specification)
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [Telemetry quality](sigma-qualidade.md)
