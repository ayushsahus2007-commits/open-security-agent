---
id: "apis-tenant-isolation"
domain: "apis"
title: "Multi-tenant isolation under concurrency, queues and pooling"
source_url: "https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html"
source_version: "OWASP Multi-Tenant Security Cheat Sheet / PostgreSQL current documentation / ASVS 5.0 V8"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-488", "CWE-639", "CWE-668"]
owasp_ids: ["A01:2025", "A06:2025"]
asvs_chapters: ["V8", "V15"]
attack_ids: []
related_ids: ["apis-object-and-function-authorization", "data-database-rls-least-privilege", "apis-webhooks-async-messaging", "foundations-concurrency"]
---
# Multi-tenant isolation under concurrency, queues and pooling

## Control objective

Tenant isolation usually holds on the simple request path and breaks where execution context is reused or handed over: a pooled database connection that still carries the previous tenant's setting, a worker thread with a stale thread-local, a cache entry keyed without the tenant, or a queue consumer that trusts a tenant ID in the message body. The result is one customer reading or changing another's data, often only under load. Inventory every place the tenant ID is stored or derived: request context, connection and session state, caches, queues, scheduled jobs, object storage prefixes, search indexes, and logs.

## Architecture and review signals

- Tenant kept in a mutable global, a static field, a `ThreadLocal` that is not cleared in a `finally` block, or a context that does not follow the work across `async` boundaries and executor pools.
- Database tenant context set with a session-level `SET` on a pooled connection. With PgBouncer transaction pooling, or any pool that does not reset connections, the value reaches the next borrower.
- Cache keys, memoised results, idempotency keys, rate-limit buckets and lock names built without the tenant ID.
- Queue messages where the consumer reads the tenant from the payload, with nothing binding that value to the authenticated producer.
- Background jobs and migrations that run as a role exempt from RLS policies, or that loop over all tenants with one shared context variable.
- Shared object storage or a shared search index with the tenant as a filter the caller can omit.

## Defensive pattern

Resolve the tenant once from the verified token or session, store it in an immutable request-scoped context, and pass it explicitly to queue messages and jobs. Make the data layer refuse to run a query when no tenant is set. In PostgreSQL set the tenant inside the transaction with `SET LOCAL` or `set_config(..., true)` and enforce it with RLS policies that also apply to the table owner. Reset pooled connections on return (`DISCARD ALL` or the pool's reset query). Prefix every cache key, lock and storage path with the tenant through one shared helper. Sign or authenticate queue messages so the tenant field is the producer's verified tenant, and have the consumer rebuild its context from that field for each message, clearing it afterwards.

## Verification

Run a concurrency test in a test environment: two tenants with distinct canary values, several hundred interleaved requests through a pool smaller than the request count, and an assertion that no response contains the other tenant's canary. Borrow a connection, set the tenant, return it, borrow again and assert the setting is empty. Run a query with no tenant set and expect an error or zero rows. Publish a message whose payload names tenant B from a producer authenticated as tenant A and expect the consumer to reject it.

## Primary references

- [OWASP Multi-Tenant Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html)
- [PostgreSQL, Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
- [PostgreSQL, SET](https://www.postgresql.org/docs/current/sql-set.html)
- [PgBouncer, Features](https://www.pgbouncer.org/features.html)
- [AWS Well-Architected SaaS Lens, Tenant Isolation](https://docs.aws.amazon.com/wellarchitected/latest/saas-lens/tenant-isolation.html)
- [MITRE CWE-488](https://cwe.mitre.org/data/definitions/488.html)
