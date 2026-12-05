---
id: "apis-object-and-function-authorization"
title: "Authorization by object, function and tenant in APIs"
domain: "apis"
subdomain: "object-and-function-authorization"
source_id: "owasp-api"
source_url: "https://owasp.org/API-Security/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-oauth-oidc"]
cwe_ids: ["CWE-639", "CWE-862"]
attack_ids: []
language: "en"
sha256: "4ad57f05b4eb99962be2c99905364ae137c397e5437dbdbb97f2eadb0f879062"
---
# Authorization by object, function and tenant in APIs

## Technical overview and architecture

The gateway authenticates, the application decides by action and object, and the storage needs to maintain the scope in joins, caches, connections, and jobs. Subscriptions keep session beyond a request.

## Prerequisites

Collect the REST, GraphQL, gRPC or WebSocket scheme, roles, resolvers, queues and isolation rules. Identify synchronous and asynchronous paths.

## Invariants and trust boundaries

The effective key is main × tenant × action × object. The tenant derives from verified context. Idempotence needs to be linked to actor, operation and scope. Sensitive fields have specific authorization.

## Failure classes, evidence, and false positives

Solving, loaders, alternative methods, batch and connection reuse can ignore scope. IP-only quota distorts abuse behind NAT. A 404 can mask desired policy.

## Authorized assessment and evidence interpretation

Mount offline matrix of two tenants and papers with fixtures. Compare non-existence, lack of permission, partial update and export. Correlate query, policy decision and result without real data.

## Mitigation, contextual impact, and retesting

Use central authorization with per-object policies, scope cache key, storage restrictions and quota for appropriate dimensions. Invalide subscriptions after change of authorization. Evaluate the impact by the asset, effective authority, and observable condition described in the analysis.

## Limitations and open questions

The isolated HTTP response little informs about asynchronous effects. Deduplication depends on the storage and semantics of the contract.

## Primary references

- [Primary reference](https://owasp.org/API-Security/)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc8725.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc8705.html)
- [Additional reference](https://openid.net/specs/openid-connect-core-1_0.html)

## Related article

- [OAuth 2.0, OIDC, JWT and token link](oauth-oidc.md)
