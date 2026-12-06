---
id: "foundations-reliability"
domain: "foundations"
title: "Reliability, SLO, error budget and recovery"
source_url: "https://sre.google/sre-book/service-level-objectives/"
source_version: "Google SRE Book / NIST SP 800-34 Rev. 1 / NIST SP 800-160 Vol. 2 Rev. 1"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-400", "CWE-770", "CWE-636"]
owasp_ids: ["A06:2025", "A10:2025"]
asvs_chapters: ["V15", "V16"]
attack_ids: ["T1499", "T1490", "T1485"]
related_ids: ["apis-rate-limiting-resource-exhaustion", "detection-ransomware-resilience-incident-response", "foundations-distributed-systems"]
---
# Reliability, SLO, error budget and recovery

## Control objective

Availability is a security property, and failure handling decides whether the other controls still hold when a dependency is slow or down. Check bounded work, failure handling and recovery. Unbounded work lets one client exhaust a service. A control that fails open under load is switched off exactly when an attacker applies load. A backup that has never been restored is not a recovery plan. Inventory the resource bounds of every operation, every dependency of a security decision (identity provider, policy engine, rate limiter, KMS, log pipeline) with its failure mode, and the SLOs and recovery objectives (RTO and RPO) that apply.

## Architecture and review signals

- Unbounded work: no limit on request body, page size, query time, nesting depth or decompressed size; unbounded queues and thread pools.
- Outbound calls with no timeout and no deadline passed down the call chain.
- Retries with no cap, backoff or jitter, stacked at several layers so they multiply; retries of operations that are not idempotent.
- Fail-open paths: a `catch` around an authorization, rate-limit or malware-scan call that proceeds on error; a circuit breaker whose open state skips the check; a flag service outage that defaults a feature to enabled.
- Security telemetry treated as best effort: audit events dropped when a queue is full, no alert when a log source goes silent, no SLO on pipeline delay.
- Recovery gaps: backups deletable with production credentials, no immutable or offline copy, restores never exercised, RTO and RPO undocumented.

## Defensive pattern

Bound size, count, time and concurrency everywhere, per tenant where tenants share capacity, and reject early with 413 or 429 and `Retry-After`. Set a timeout on every call. Retry only idempotent operations, with capped exponential backoff, jitter and a retry budget.

Choose the failure mode of each control on purpose: authentication, authorization and integrity checks fail closed, and any control allowed to fail open is documented and alerts when it does. Define SLOs for security functions too, such as login latency, log delivery delay and alert pipeline freshness, and let the error budget policy gate risky changes. Keep at least one immutable or offline backup copy under separate credentials, and measure tested restores against RTO and RPO.

## Verification

In a test environment, send oversized bodies, deeply nested documents, slow clients and maximum page sizes; expect bounded memory and latency and 4xx rejections. Delay or block each security dependency with `tc netem` or a fault-injection proxy and record whether requests are denied or allowed, then compare with the documented mode. Stop the log shipper and confirm an alert on silence within the SLO. Run a restore drill into an isolated environment: validate integrity, time it against the RTO, measure data loss against the RPO, and confirm the production role cannot delete the backup.

## Primary references

- [Google SRE Book: Service Level Objectives](https://sre.google/sre-book/service-level-objectives/)
- [Google SRE Book: Addressing Cascading Failures](https://sre.google/sre-book/addressing-cascading-failures/)
- [AWS Builders' Library: Timeouts, retries, and backoff with jitter](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/)
- [NIST SP 800-34 Rev. 1: Contingency Planning Guide for Federal Information Systems](https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final)
- [NIST SP 800-160 Vol. 2 Rev. 1: Developing Cyber-Resilient Systems](https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final)
- [CWE-770: Allocation of Resources Without Limits or Throttling](https://cwe.mitre.org/data/definitions/770.html)
