---
id: "data-database-rls-least-privilege"
domain: "data"
title: "Database least privilege, row-level security (RLS) and pool isolation"
source_url: "https://cwe.mitre.org/data/definitions/284.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V8 & V14"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-284", "CWE-863", "CWE-250", "CWE-312"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8", "V13"]
attack_ids: []
related_ids: ["apis-tenant-isolation", "cloud-storage-keys-and-data"]
---
# Database least privilege, row-level security (RLS) and pool isolation

## Control objective

Application-layer authorization checks can be bypassed by a single missed `WHERE` clause, a reporting query, or a direct client API (such as PostgREST/Supabase). Enforce defense-in-depth at the database boundary through least-privilege roles, Row-Level Security (RLS), transaction-scoped session context, and protected backups.

## Architecture and review signals

- Application services connecting as a database superuser, table owner, or `BYPASSRLS` role instead of a narrowly scoped runtime role.
- Tables exposed to client SDKs or multi-tenant queries where RLS is disabled, missing `WITH CHECK` policies on `INSERT`/`UPDATE`, or relying on mutable user metadata (`user_metadata`) instead of server-verified claims.
- Connection poolers (PgBouncer in transaction mode) where `SET app.tenant_id` is issued at session scope instead of `SET LOCAL` inside a transaction, leaking tenant context to the next caller.
- Unencrypted database backups, public snapshots, or non-production environments seeded with raw production PII.

## Defensive pattern

Separate schema-migration credentials from runtime application credentials; grant the runtime role only `SELECT`/`INSERT`/`UPDATE`/`DELETE` on required tables with `NOBYPASSRLS`. Enable and force RLS (`ALTER TABLE ... FORCE ROW LEVEL SECURITY`) on tenant-scoped tables, write explicit `USING` and `WITH CHECK` predicates, and bind tenant context with `SET LOCAL` inside every transaction. Encrypt backups with customer-managed KMS keys and restrict snapshot sharing.

## Verification

Write database integration tests executing as the runtime role (not superuser) across two synthetic tenants: assert that Tenant A cannot read, update, or insert rows belonging to Tenant B even if the application query omits a `WHERE tenant_id` filter, and verify that pooled connections reset tenant context between consecutive transactions.

## Primary references

- [PostgreSQL Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
- [MITRE CWE-284](https://cwe.mitre.org/data/definitions/284.html)
- [MITRE CWE-863](https://cwe.mitre.org/data/definitions/863.html)
