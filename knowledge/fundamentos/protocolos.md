---
id: "fundamentos-protocolos"
title: " Communication protocols and consistency between parsers"
domain: "fundamentos"
subdomain: "protocolos"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc9110.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.666315+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["web-http-cache"]
cwe_ids: ["CWE-345"]
attack_ids: []
language: "en"
sha256: "64ff7c2a92e843e92d80510dffa9899a62191b6d77a74ab16e3f99d71aa07f00"
---
# Communication protocols and consistency between parsers

## Model and invariant

Semantics, frame, encoding and normalization can live in different components. An intermediary can change observable version and interpretation. Cache and authorization decisions need to respect the same meaning of the message.

## Border of trust and interpretation

 Confirm method, authority, path and version by hop. Similar header may have different effects on the edge and origin. Trace should locate where the input went through canonicalization.

## Validation with synthetic evidence

Use benign requests for public and private objects with synthesized logs of two hops. Compare the cache key and the authorization decision by variant. Register entries, environment version, expected results, observed results and sample limitations.

## References

- [Primary source](https://www.rfc-editor.org/rfc/rfc9110.html)
- [Application to safety](../web/http-cache.md)
