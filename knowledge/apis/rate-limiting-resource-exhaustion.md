---
id: "apis-rate-limiting-resource-exhaustion"
domain: "apis"
title: "Rate limiting, pagination bounds, ReDoS and resource exhaustion"
source_url: "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"
source_version: "OWASP API Top 10 2023 (API4) / CWE 5.0"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-770", "CWE-400", "CWE-1333", "CWE-799"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V1", "V2", "V6"]
attack_ids: ["T1499.003", "T1110", "T1496.003"]
related_ids: ["apis-graphql-grpc-websockets", "ai-llm-output-agency-consumption"]
---
# Rate limiting, pagination bounds, ReDoS and resource exhaustion

## Control objective

Unrestricted resource consumption (OWASP API4) turns ordinary endpoints into denial-of-service or financial-exhaustion vectors (cloud compute, SMS/email/OTP billing, LLM token spend, or database lock saturation). Audit every public and authenticated endpoint for request-size caps, pagination bounds, rate limits, regex complexity, and decompression limits.

## Architecture and review signals

- List/export endpoints accepting unbounded `limit`, `page_size`, or date ranges that trigger full-table scans or multi-gigabyte memory allocations.
- Expensive operations (login, OTP/SMS/email send, password reset, PDF/image rendering, AI inference, search) lacking per-account, per-tenant, and per-IP rate/budget quotas.
- Regular expressions with nested quantifiers or overlapping alternations applied to untrusted strings (ReDoS), or archive/gzip/image decoders without maximum uncompressed size and pixel-dimension caps.
- Rate limits keyed solely on spoofable headers (`X-Forwarded-For`) instead of the trusted proxy hop or authenticated principal.

## Defensive pattern

Enforce strict server-side maximums on body size, multipart counts, pagination `limit`, query timeout, and decompressed output size. Apply layered rate limits (per principal, per tenant, and per trusted client IP) on authentication, notification, and high-cost endpoints, returning `429 Too Many Requests` with `Retry-After`. Use linear-time regex engines (such as RE2) or bounded input lengths before regex matching.

## Verification

Write unit and integration tests verifying that `limit=1000000` is clamped or rejected, oversized request bodies return `413`, repeated calls to a rate-limited endpoint trigger `429`, and long crafted strings against validation regexes complete in sub-millisecond time.

## Primary references

- [OWASP API4:2023 Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/)
- [MITRE CWE-770](https://cwe.mitre.org/data/definitions/770.html)
- [MITRE CWE-1333](https://cwe.mitre.org/data/definitions/1333.html)
