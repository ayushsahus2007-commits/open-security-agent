---
id: "fundamentos-sistemas-distribuidos"
title: "Distributed systems, causality and duplication"
domain: "fundamentos"
subdomain: "sistemas-distribuidos"
source_id: "lamport"
source_url: "https://lamport.azurewebsites.net/pubs/time-clocks.pdf"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.656487+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["forense-timeline"]
cwe_ids: ["CWE-362"]
attack_ids: []
language: "en"
sha256: "55838b1fb0b7367d200e437254d08a775edefddeab83f954d3c9438ba342a125"
---
# Distributed systems, causality and duplication

## Model and invariant

Happens-before models partial causal order. A wall clock can diverge between hosts, while message IDs and local sequences materialize edges of causality. Retries over queues with delivery at least once require semantics of idempotence.

## Border of trust and interpretation

Compare event time and intake. Do not deduct uniqueness from a successful message. Check deduplication, persistence, rollback, and external status that does not participate in the transaction.

## Validation with synthetic evidence

Simulate A send and B receive before recording the A clock. The output must separate causal order from ordering the timestamps and register the uncertainty window. Register entries, environment version, expected results, observed and sample limitations.

## References

- [Primary source](https://lamport.azurewebsites.net/pubs/time-clocks.pdf)
- [Application to safety](../forense/timeline.md)
