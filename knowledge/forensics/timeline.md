---
id: "forensics-timeline"
title: "Timelines from disk, memory, and logs"
domain: "forensics"
subdomain: "timeline"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/86/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["forensics-chain-of-custody"]
cwe_ids: ["CWE-778"]
attack_ids: []
language: "en"
sha256: "b839fe2fb19dda31eeb27efa5958acb20303e54c2dc658c338a18a1ee75be6e3"
---
# Timelines from disk, memory, and logs

## Technical overview and architecture

The timeline integrates times of creation, writing, event and ingestion, tied to context. Memory reveals state at the moment of acquisition.

## Prerequisites

Identify fonts, formats, drive, clock offset, boot IDs, and memory collection or proof disk.

## Invariants and trust boundaries

Register raw and normalized timestamp, offset and trust. Order relationships are only strong with temporal consistency or explicit causality.

## Failure classes, evidence, and false positives

Local TZ, skew, replay and ingestive latency can produce wrong orders. PID can be reused after closure.

## Authorized assessment and evidence interpretation

Compare fictitious events by host, boot, PID, sequence and timeout. Use uncertainty intervals when clocks are not comparable.

## Mitigation, contextual impact, and retesting

Synchronize clocks, preserve series and enrich with stable IDs. Retest observability with known delay and controlled origin. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

The absence of artifact may result from partial collection. Treat negative conclusions as conditional to coverage.

## Primary references

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/86/final)

## Related article

- [Chain of custody, integrity and forensic derivatives](chain-of-custody.md)
