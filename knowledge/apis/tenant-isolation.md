---
id: "apis-tenant-isolation"
title: "Multi-tenant isolation under concurrency, queues and pooling"
domain: "apis"
subdomain: "tenant-isolation"
source_id: "owasp-api"
source_url: "https://owasp.org/API-Security/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.339185+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-object-and-function-authorization"]
cwe_ids: ["CWE-639", "CWE-862"]
attack_ids: []
language: "en"
sha256: "f7195108030196f9e882ddc50c906f28ce8f7628c33d7b76ab43215a2f963740"
---
# Multi-tenant isolation under concurrency, queues and pooling

## Technical overview and architecture

Gateway, API, workers and database observe identities at different times. An authorized request at 10am does not prove that a job is authorized at 11am. Model the edges as tuples (actor, authority, tenant, object, action, instant). Distinguishing execution delegated by the user of an institutional task changes the reauthorization rule. The second needs a major service and explicit policy.

## Prerequisites and boundaries

Gather routes, resolvers, jobs, cache names and connection cycle. For each edge, identify who creates, who validates and who consumes the tenant identifier. The body tenant can select previously authorized context. Storage must continue applying scope in query and relationships. RLS may offer additional protection when its deployment does not allow accidental bypass.

## Invariants and project failures

| Border | Invariant | Useful evidence |
|---|---|---|
| API → SQL | Each object and relation belongs to the authorized scope | Query, active role and effective predicate |
| Transaction → pool | Context linked to the transaction is discarded when closing it | Connection acquisition/return trace and result in two scopes |
| API → queue | Message links type, authority and references | DTO, version, production and decision on consumption |
| Worker → storage | Artifact and link have defined tenant, identity and expiration | Artefact URL type, policy and metadata |
| API → cache | Visibility identity integrates key and invalidation | Key without personal data, TTL and cache motive hit |

The presence of a tenant in the JWT field does not prove binding to objects. A worker who accepts the assertion made by the application must distinguish it from editable data in the payload. An authorization cache based only on the object ID assumes a stable global ID and policy, two properties that need proof.

## Evidence, safe assessment and false positives

Create two own tenants with the same local identifier feature and one user in each. The matrix varies tenant, role, action, version and object status. Include a revoked authorization between queue and execution. Compare the expected decision, local trace, line count and artifact presence. With a pool of a connection, run sequential fixtures separated by commit and rollback. First test the main authorized, then the other tenant and then a non-context execution. A 404 response may represent legitimate concealment, non-existent resource or scope failure. Compare the decision records and the artifact status.

## Mitigation, contextual impact, and retesting

Authorization policy must be triggered in each protected consumer. Propose authenticated or referenced context by the server, limit duration, partition keys and prefer constraints by incorporating tenants into relationships. In PostgreSQL, confirm the current RLS policy and the effective role. `BYPASSRLS`, use of `FORCE ROW LEVEL SECURITY` and transactional cycle before assigning coverage. For asynchronous transactions, define whether the executor revalidated user access or operates under an independent service policy. Retest reading, alteration, export, revocation and non-existence. The acceptance criterion requires no reading, alteration or artifact between boundaries and the authorized case still functional.

## Limitations

Fixtures confirm observed contracts. Replication, reprocessing and backup restoration have their own paths. Without observing queue consumption, the coverage ends on request.

## Primary references

- [OWASP API Security](https://owasp.org/API-Security/)
- [PostgreSQL Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
- [Object-level authorization](object-and-function-authorization.md)
