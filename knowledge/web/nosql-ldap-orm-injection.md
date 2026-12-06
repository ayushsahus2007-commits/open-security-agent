---
id: "web-nosql-ldap-orm-injection"
domain: "web"
title: "NoSQL, LDAP and ORM query-builder injection"
source_url: "https://cwe.mitre.org/data/definitions/943.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V1"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-943", "CWE-90", "CWE-89"]
owasp_ids: ["A05:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1190"]
related_ids: ["web-sql-injection", "apis-tenant-isolation"]
---
# NoSQL, LDAP and ORM query-builder injection

## Control objective

Injection is not limited to raw SQL strings. Document databases (MongoDB, Elasticsearch), directory services (LDAP), and ORM query builders allow untrusted objects or filter strings to alter query logic, bypass authentication, or extract cross-tenant records when types and operators are not strictly constrained.

## Architecture and review signals

- Request bodies or query parameters parsed as nested objects and passed directly into MongoDB filters (`findOne(req.body)`), allowing operator keys such as `$ne`, `$gt`, `$regex`, or `$where`.
- Server-side JavaScript execution in NoSQL (`$where`, `$function`, mapReduce) or unescaped Elasticsearch/Lucene query strings.
- LDAP search filters or Distinguished Names constructed via string interpolation without RFC 4515/4514 escaping.
- ORM escape hatches (`Sequelize.literal`, `Prisma.$queryRawUnsafe`, `TypeORM.createQueryBuilder().where(...)`, Django `.extra()` / `RawSQL`) or unvalidated dynamic `orderBy` / `select` field names.

## Defensive pattern

Validate every incoming filter field against an explicit schema that enforces primitive scalar types (rejecting unexpected objects/arrays and keys starting with `$` or `.`). Disable server-side JavaScript in document databases. Escape LDAP filter and DN values with standard library helpers. In ORMs, use typed query APIs, map dynamic sort/filter columns through a static allowlist, and always attach tenant-scope predicates at the repository boundary.

## Verification

Add regression fixtures passing an object payload (`{"$ne": ""}`) where a string username or filter is expected, and an LDAP special-character string (`*)(uid=*`) to directory lookup helpers. Assert that schema validation rejects non-scalar inputs before reaching the driver and that LDAP queries treat special characters literally.

## Primary references

- [MITRE CWE-943](https://cwe.mitre.org/data/definitions/943.html)
- [MITRE CWE-90](https://cwe.mitre.org/data/definitions/90.html)
- [OWASP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
