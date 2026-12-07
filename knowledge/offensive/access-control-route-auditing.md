---
id: "offensive-access-control-route-auditing"
domain: "offensive"
title: "Broken access control: route-table extraction and neighbour-difference auditing"
source_url: "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"
source_version: "OWASP Top 10:2025 A01 / OWASP API Security Top 10 2023 (API1 BOLA, API5 BFLA) / MITRE ATT&CK v20.1"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-862", "CWE-639", "CWE-285", "CWE-284"]
owasp_ids: ["A01:2025"]
asvs_chapters: ["V8"]
attack_ids: ["T1190", "T1133"]
related_ids: ["apis-object-and-function-authorization", "offensive-web-application-assessment", "offensive-autonomous-pentest-agent-architecture", "offensive-engagement-authorization-scope"]
---
# Broken access control: route-table extraction and neighbour-difference auditing

## Control objective

Broken access control is the top category of the OWASP Top 10:2025 and the first two entries of the OWASP API Security Top 10 (BOLA and BFLA). The dangerous cases are rarely a route with no authorization anywhere; they are the one route that forgot the check its neighbours have — a `PUT /orders/{id}` whose sibling `GET /orders/{id}` is guarded, or an object-scoped endpoint that trusts an identifier from the request. A flat scan that counts routes and guards separately cannot see this, because the signal is the *difference* between a route and its siblings. The objective is a complete route table — method, path, handler, and the middlewares or decorators that guard each route — and then a comparison that surfaces the mutating or object-scoped routes whose same-resource neighbours are guarded and which are not.

## Architecture and review signals

- Authorization enforced per route by a decorator or middleware, with one mutating route (`POST`/`PUT`/`DELETE`/`PATCH`) in a resource missing the guard its siblings carry (CWE-862, missing function-level authorization / BFLA).
- Object-scoped routes (`/{id}`, `/<int:pk>`, `/:id`) that reach a record by a request-supplied identifier without an ownership check (CWE-639, IDOR / BOLA).
- Guards that exist but are the wrong kind: authentication present, authorization (ownership, role, tenant) absent — a logged-in user reaching another tenant's object.
- Authorization assumed from global middleware (`app.use(auth)`) whose ordering or path scope does not actually cover the route, so the per-route gap is masked.
- Conventionally public endpoints (login, registration, token refresh, webhooks, health) that must stay unauthenticated — excluding them is what keeps the signal precise.

## Defensive pattern

Enforce every authorization decision on the server against the authenticated principal, keyed to a non-guessable identity, and deny by default. Make authorization a declarative, auditable property of each route (a required dependency, a guard decorator, a policy middleware mounted on the router) rather than an ad-hoc check inside the handler, so a missing one is visible in the route table. Separate authentication from authorization and always check ownership or tenancy for object-scoped routes. Keep the list of intentionally public routes explicit and small. Add a test that fails when a new mutating or object-scoped route ships without a guard.

## Verification

Extract the route table deterministically and compare each route with its resource neighbours: `python3 -m open_security_agent route-audit --scope <dir>` reads Python routes with the standard-library `ast` module and Express, NestJS and Next.js routes structurally, then reports the mutating or object-scoped routes whose siblings are guarded. Each candidate is a review target with a file-and-line locator and the guarded sibling as evidence, not a confirmed break. Confirm reachability of the request-controlled identifier to the data access with a light interprocedural source-to-sink slice, and — only inside an authorized engagement and against a loopback or explicitly authorized target — prove or disprove the gap with a benign differential replay: the same request with no token, a tenant A token and a tenant B token, comparing the responses. Record the three responses as evidence; never run a destructive payload. Pair the result with the object-and-function-authorization note for the server-side fix.

## Primary references

- [OWASP Top 10:2025 A01, Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP API Security Top 10 2023: API1 BOLA and API5 BFLA](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [MITRE CWE-862: Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
- [MITRE CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [MITRE ATT&CK T1190, Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
