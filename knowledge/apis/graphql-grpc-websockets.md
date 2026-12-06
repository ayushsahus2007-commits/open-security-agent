---
id: "apis-graphql-grpc-websockets"
domain: "apis"
title: "GraphQL, gRPC and WebSocket security boundaries"
source_url: "https://owasp.org/API-Security/"
source_version: "OWASP API Top 10 2023 / ASVS 5.0 V4"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-285", "CWE-400", "CWE-770", "CWE-1385"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V4", "V8"]
attack_ids: []
related_ids: ["apis-object-and-function-authorization", "apis-rate-limiting-resource-exhaustion"]
---
# GraphQL, gRPC and WebSocket security boundaries

## Control objective

Non-REST API protocols frequently bypass perimeter middleware designed around URL paths and HTTP verbs. Audit GraphQL resolvers, gRPC interceptors, and WebSocket upgrade/message handlers to verify that authentication, per-field/per-message authorization, origin checks, and query complexity limits are enforced uniformly.

## Architecture and review signals

- GraphQL endpoints with unrestricted query depth, alias/batching amplification, unauthenticated introspection in production, or authorization enforced only at the top-level query rather than on nested resolvers and mutations.
- gRPC services exposing server reflection publicly, relying on unverified cleartext metadata headers (`x-user-id`) across untrusted hops, or omitting per-method authorization interceptors.
- WebSocket handshake endpoints that rely on ambient cookies without validating the `Origin` header (Cross-Site WebSocket Hijacking, CSWSH), or long-lived sockets that never re-check token expiry/revocation on subsequent frames.

## Defensive pattern

In GraphQL, enforce authorization inside the domain/resolver layer on every object and sensitive field, cap query depth, alias count, and cost complexity, use persisted queries where feasible, and disable introspection in production. In gRPC, enforce mTLS or verified JWTs in a mandatory server interceptor and deny-by-default per RPC method. For WebSockets, validate exact `Origin` on upgrade, authenticate with short-lived scoped tokens, authorize every inbound message frame, and close connections on session revocation.

## Verification

Write integration fixtures testing: a deeply nested or aliased GraphQL query rejected by complexity limits, a nested field denied for an unauthorized tenant, a WebSocket upgrade with an untrusted `Origin` rejected with 403, and a revoked token rejected on subsequent message frames.

## Primary references

- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/)
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- [MITRE CWE-1385](https://cwe.mitre.org/data/definitions/1385.html)
