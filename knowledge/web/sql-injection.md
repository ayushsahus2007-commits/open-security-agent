---
id: "web-sql-injection"
domain: "web"
title: "SQL injection and parameter binding"
source_url: "https://cwe.mitre.org/data/definitions/89.html"
source_version: "CWE 5.0"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-89"]
owasp_ids: ["A05:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1190"]
related_ids: ["apis-tenant-isolation"]
sha256: "9c6f2b423db6f81b2c46eef393e7ff52a63c0d2aacf11d755fcf82575d59f74d"
---
# SQL injection and parameter binding

## Control objective

SQL injection is a failure to keep statement structure separate from data. Enumerate query calls, raw ORM escape hatches, reporting and export workers, and stored procedures that construct dynamic SQL. Treat data read back from a database as untrusted at a later query boundary.

## Defensive pattern

Use driver-bound values and a closed mapping for identifiers or sort directions that cannot be bound. Keep tenant predicates and database roles explicit. For Python's SQLite driver, `db.execute("SELECT name FROM users WHERE tenant_id = ? AND id = ?", (tenant_id, user_id))` binds the values separately. Other drivers use different placeholder conventions.

## Verification

Use two synthetic tenants and ordinary inputs that include punctuation, Unicode, and empty strings. Assert the expected result and verify that the query template remains constant across values. Verify that an unsupported sort option is rejected before execution. Evidence is the bound-call location and the test result. A scanner flag on a static statement alone leaves the data-flow question unresolved.

## Primary reference

- [MITRE CWE-89](https://cwe.mitre.org/data/definitions/89.html)
