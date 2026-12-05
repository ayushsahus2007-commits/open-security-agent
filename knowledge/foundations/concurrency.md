---
id: "foundations-concurrency"
title: "Concurrency, linearizability, and atomicity testing"
domain: "foundations"
subdomain: "concurrency"
source_id: "herlihy"
source_url: "https://doi.org/10.1145/78969.78972"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.665117+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["web-sessions-and-origins"]
cwe_ids: ["CWE-362"]
attack_ids: []
language: "en"
sha256: "c3958013a1317b2ff65a4eaa3d9bbfb285b93dfbd34333564f453641c9a6dca1"
---
# Concurrency, linearizability, and atomicity testing

## Model and invariant

Linearizability compares competing operations to a sequential order that respects the actual order of non-overlapping operations. Transactional isolation, idempotence and writing atomicity may have different scopes.

## Border of trust and interpretation

A check followed by writing in different processes does not form atomic operation by itself. The test requires feeds with timestamps, result, restrictions and durable effects. Rare race requires design of reproducibility by contract.

## Validation with synthetic evidence

Use synthetic balance and two legitimate competing requests. The result needs to preserve the invariant in commit, rollback and retry. Register entries, environment version, expected results, observed and sample limitations.

## References

- [Primary source](https://doi.org/10.1145/78969.78972)
- [Application to safety](../web/sessions-and-origins.md)
