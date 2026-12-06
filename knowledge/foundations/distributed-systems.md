---
id: "foundations-distributed-systems"
domain: "foundations"
title: "Distributed systems, causality and duplication"
source_url: "https://raft.github.io/raft.pdf"
source_version: "Raft (extended version) / etcd v3.5 API guarantees / RFC 7519 / RFC 8915"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-294", "CWE-837", "CWE-362", "CWE-636"]
owasp_ids: ["A06:2025", "A10:2025"]
asvs_chapters: ["V9", "V15"]
attack_ids: []
related_ids: ["apis-webhooks-async-messaging", "foundations-concurrency", "apis-business-logic-race-conditions", "forensics-timeline"]
---
# Distributed systems, causality and duplication

## Control objective

Across nodes there is no shared clock, no promise that a message arrives exactly once, and no way to tell a dead peer from a slow one. Security decisions that assume otherwise fail. Two nodes each believe they are leader and both authorise writes (split brain). A revoked credential keeps working on a replica that has not heard yet. A message delivered twice is executed twice. Inventory every decision made on replicated or cached state (sessions, revocation, permissions, flags), every queue consumer, every use of wall-clock time and every lock or leader election.

## Architecture and review signals

- Leases or locks without fencing, for example Redis `SET NX PX`, where a holder paused by garbage collection or VM migration outlives the TTL and still writes because the storage layer checks no monotonic token.
- Authorization served from caches or replicas with unbounded staleness: role removal, tenant suspension or key revocation propagated asynchronously with no maximum age; JWTs with a long `exp` and no revocation path.
- At-least-once consumers (SQS, Kafka, webhooks) with handlers that are not idempotent, deduplication keyed on a sender-controlled value, or a deduplication window shorter than the retry window.
- Replay: signed messages whose signature does not cover a timestamp and a unique ID, or receivers that never store seen IDs; one-time tokens with no `jti` tracking.
- Clock trust: expiry checks with no skew bound, unauthenticated NTP, audit ordering or last-write-wins based on client-supplied timestamps.
- Undefined partition behaviour: a component that allows requests when the policy or identity service is unreachable.

## Defensive pattern

Elect leaders through a consensus store (etcd, ZooKeeper, a Raft library) and pass its term or revision as a fencing token that the protected resource rejects when it is lower than the last one seen. Make every handler idempotent with a key stored in the same transaction as the effect.

Bound staleness with short token lifetimes, pushed revocation and a maximum cache age. Sign timestamp, message ID and body together, reject messages outside a small window, and reject repeated IDs inside it. Synchronise clocks with authenticated time (NTS, RFC 8915), allow a small explicit leeway on `exp` and `nbf`, and order events by versions or logical counters. Authorization fails closed during a partition.

## Verification

In a test cluster, partition the leader and pause it with `SIGSTOP` past the lease TTL, resume it with `SIGCONT`, and assert its writes are rejected by the fencing check. Deliver the same message twice and out of order and assert one effect. Replay a captured signed request after the window, and inside the window with the same ID; expect rejection both times. Shift one node's clock by ten minutes and assert tokens outside the leeway are refused. Revoke a credential and measure the time until every replica denies it against the documented bound.

## Primary references

- [In Search of an Understandable Consensus Algorithm (Raft, extended version)](https://raft.github.io/raft.pdf)
- [etcd API guarantees](https://etcd.io/docs/v3.5/learning/api_guarantees/)
- [AWS Builders' Library: Making retries safe with idempotent APIs](https://aws.amazon.com/builders-library/making-retries-safe-with-idempotent-APIs/)
- [Apache Kafka documentation: message delivery semantics](https://kafka.apache.org/documentation/#semantics)
- [RFC 7519: JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519.html)
- [RFC 8915: Network Time Security for the Network Time Protocol](https://www.rfc-editor.org/rfc/rfc8915.html)
