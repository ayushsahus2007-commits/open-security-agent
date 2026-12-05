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

- [Sessions, origin and browser-server trust boundaries](web-sessions-and-origins.md)

Origin in CyberSec 2.0.2: `web-http-cache`. The primary source and applicable versions are in the text. SHA-256 of the original body: `dc918560f33b9943546c564e235ce64a9c21da86c5690f65248630cc4d7d82ae`.
