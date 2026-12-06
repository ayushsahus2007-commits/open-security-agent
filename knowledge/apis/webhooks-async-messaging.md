---
id: "apis-webhooks-async-messaging"
domain: "apis"
title: "Inbound and outbound webhooks, event authenticity and replay windows"
source_url: "https://cwe.mitre.org/data/definitions/345.html"
source_version: "CWE 5.0 / OWASP API Top 10 2023 (API7/API10)"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-345", "CWE-294", "CWE-347", "CWE-918"]
owasp_ids: ["A01:2025", "A08:2025"]
asvs_chapters: ["V1", "V11"]
attack_ids: []
related_ids: ["web-ssrf", "architecture-tenant-jobs"]
---
# Inbound and outbound webhooks, event authenticity and replay windows

## Control objective

Webhooks and asynchronous event consumers often bypass interactive session authentication and trigger high-impact actions such as billing fulfillment, account provisioning, or deployment triggers. Audit both inbound webhook receivers (authenticity, replay, ordering) and outbound webhook dispatchers (SSRF, redirect following, secret exposure).

## Architecture and review signals

- Inbound webhook handlers that parse JSON payloads without verifying a cryptographic signature over the exact raw request bytes, or compare signatures using `==` instead of constant-time comparison (`hmac.compare_digest`).
- Missing timestamp tolerance window or event-ID deduplication store, allowing captured valid webhooks to be replayed indefinitely.
- Outbound user-configured webhook URLs fetched directly from application servers without DNS-resolution IP filtering, redirect re-validation, or dedicated egress proxies (enabling SSRF to cloud metadata or internal services).
- Queue consumers trusting tenant IDs or privilege flags embedded in untrusted message payloads without re-validating authorization against the authoritative store.

## Defensive pattern

Verify inbound webhooks with HMAC-SHA256 (or asymmetric provider signatures) over the raw request body and timestamp header using constant-time comparison. Reject events outside a bounded clock-skew window (for example 5 minutes) and persist processed event IDs for idempotency. For outbound webhooks, route delivery through an isolated egress worker that resolves DNS once, blocks private/link-local/loopback ranges, disables or re-validates redirects, and enforces strict connect/read timeouts.

## Verification

Write unit tests covering a valid signed webhook, a tampered body, a wrong signature, an expired timestamp, and a replayed event ID; assert only the first valid event mutates state. For outbound dispatchers, verify that loopback and RFC 1918/link-local target URLs (including redirect targets) are rejected before socket connection.

## Primary references

- [MITRE CWE-345](https://cwe.mitre.org/data/definitions/345.html)
- [MITRE CWE-294](https://cwe.mitre.org/data/definitions/294.html)
- [OWASP API10:2023 Unsafe Consumption of APIs](https://owasp.org/API-Security/editions/2023/en/0xaa-unsafe-consumption-of-apis/)
