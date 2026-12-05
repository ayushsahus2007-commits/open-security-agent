---
id: "web-sessions-and-origins"
title: "Sessions, origin and browser-server trust boundaries"
domain: "web"
subdomain: "sessions-and-origins"
source_id: "asvs"
source_url: "https://owasp.org/www-project-application-security-verification-standard/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["web-http-cache"]
cwe_ids: ["CWE-352", "CWE-384", "CWE-614", "CWE-1004"]
attack_ids: []
language: "en"
sha256: "af61f6ac9c929889c9e18652c01b4a68172d79b2eead0702f672adec7ba8508d"
---
# Sessions, origin and browser-server trust boundaries

## Technical overview and architecture

The browser applies policy of origin, transport, cookies and CSP. The backend applies authorization, validates parameters and controls egress. Parsers inserts data into different SQL, HTML, URL and template contexts.

## Prerequisites

Invent identity, cookies, CSP, CORS, rendering and functions that seek URLs. Register configuration by environment.

## Invariants and trust boundaries

Sessions need renewal after privilege change. Each sink requires typed parameter or contextual encoding. Backend fetches require destination policy applied also after resolution and redirect.

## Failure classes, evidence, and false positives

Cookie shared between subdomains expands the boundary. CSP Report-Only generates evidence of observed policy. Check-then-write transitions without atomicity weaken business rules.

## Authorized assessment and evidence interpretation

Review routes and sinks in your own code. Use benign entries, profile matrix tests, and concurrent fixture transactions to check balance or quota limits.

## Mitigation, contextual impact, and retesting

Use parameterized APIs, cookies with minimal scope, origin validation when applicable, controlled egress and transactional restrictions. Retest session change, timeout, competition and denied states. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

CORS conditions reading between sources and authorization remains on the server. CSP limits the impact of certain failures. Check actual browser profile and extensions effects.

## Primary references

- [Primary reference](https://owasp.org/www-project-application-security-verification-standard/)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc9110.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc6265.html)

## Related article

- [HTTP Consistency, parsers and shared cache](http-cache.md)
