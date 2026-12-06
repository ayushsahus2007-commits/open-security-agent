---
id: "web-ssrf"
domain: "web"
title: "Server-side request forgery (SSRF) and outbound policy"
source_url: "https://cwe.mitre.org/data/definitions/918.html"
source_version: "CWE 5.0"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-918"]
owasp_ids: ["A01:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1190"]
related_ids: ["networking-dns-segmentation"]
sha256: "16669bc6bffbbc8949737c1e65c264ae0d5f5662f4fa34af3f974f758234bab1"
---
# Server-side request forgery (SSRF) and outbound policy

## Control objective

Server-side request forgery (SSRF) arises when a caller influences a destination reached with server-side network authority. Inventory URL previewers, webhook verification, importers, image processors, and downstream redirect handling.

## Defensive pattern

Prefer a server-side destination registry keyed by a tenant-authorized identifier. When arbitrary external URLs are necessary, centralize allowlist, scheme, redirect, resolution, and address checks in an outbound service. Enforce egress independently of the URL parser. Preserve the same destination decision through connection establishment and every redirect.

## Verification

Use a fake resolver and an instrumented transport with a small allowlist. Assert that unknown destinations and denied redirect decisions never reach the transport. Confirm that the authorized synthetic endpoint works. Record the policy result and the transport call count. Cluster and cloud egress enforcement need separate evidence.

## Primary reference

- [MITRE CWE-918](https://cwe.mitre.org/data/definitions/918.html)
