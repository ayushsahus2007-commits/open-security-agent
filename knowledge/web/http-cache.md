---
id: "web-http-cache"
title: "HTTP Consistency, parsers and shared cache"
domain: "web"
subdomain: "http-cache"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc9111.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["web-sessions-and-origins"]
cwe_ids: ["CWE-444", "CWE-525"]
attack_ids: []
language: "en"
sha256: "09922317819506bd77fde3388dd74083c50d07e23c11ffbd04f63e54af6efc53"
---
# HTTP Consistency, parsers and shared cache

## Technical overview and architecture

The chain converts method, URI, authority, headers and frame. The cache has key, variants, storage policy, freshness and revalidation.

## Prerequisites

List CDN, reverse proxies, backgrounds, HTTP versions, redirects and cache key rules. Separate configured, published and observed.

## Invariants and trust boundaries

Access decision and routing should use consistent canonical interpretation. A personalized response requires explicit policy on sharing and variation. Identity verified in the edge needs to link to the identity of the origin.

## Failure classes, evidence, and false positives

Influenced key heads, divergence of normalization and conflicted cache rules may cause exposure or inconsistency. Stale and revalidation explain legitimate divergence.

## Authorized assessment and evidence interpretation

Use local fixtures with two fictional profiles and represent each decision as key, source, version and result. Compare traces of public and private objects without offensive payloads.

## Mitigation, contextual impact, and retesting

Define explicit policy for private responses, align normalization and reject ambiguous entries by default in parser. Retest variants, revalidation, miss cache and session change. Evaluate the impact by the asset, effective authority and the observable condition described in the analysis.

## Limitations and open questions

Heads Age and Vary need joint analysis with the CDN. Exposure proof requires evidence of content and context. See RFC 9110 and 9112.

## Primary references

- [Primary reference](https://www.rfc-editor.org/rfc/rfc9111.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc9110.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc6265.html)

## Related article

- [Sessions, origin and browser-server trust boundaries](sessions-and-origins.md)
