---
id: "apis-object-and-function-authorization"
domain: "apis"
title: "Authorization by object, function and tenant in APIs: BOLA, IDOR and BFLA"
source_url: "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
source_version: "OWASP API Security Top 10 2023 (API1, API5) / ASVS 5.0 V8"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-639", "CWE-862", "CWE-863", "CWE-285"]
owasp_ids: ["A01:2025"]
asvs_chapters: ["V8", "V4"]
attack_ids: []
related_ids: ["apis-tenant-isolation", "apis-mass-assignment-data-exposure", "apis-graphql-grpc-websockets", "data-database-rls-least-privilege"]
---
# Authorization by object, function and tenant in APIs: BOLA, IDOR and BFLA

## Control objective

Two failures account for most API data breaches found in review. Broken Object Level Authorization (BOLA, API1:2023, also called Insecure Direct Object Reference or IDOR) is an endpoint that takes an object identifier from the request and returns or changes the object without checking that the caller may access that specific object. Broken Function Level Authorization (BFLA, API5:2023) is an endpoint or method meant for one role that any authenticated caller can invoke. Inventory every route and method, every parameter that names an object (path, query, body, header, nested JSON), the owner of each object type, and the role required for each function.

## Architecture and review signals

- Handlers that load by primary key alone, such as `Order.findById(req.params.id)`, with no owner or tenant predicate in the query and no policy call after loading.
- The acting user or tenant taken from the request (`userId` in the body, an `X-Tenant-Id` header, a query parameter) instead of from the verified session or token.
- Checks present on `GET` but missing on `PUT`, `PATCH`, `DELETE` or bulk and export variants of the same resource.
- Child resources checked only at the parent: `/accounts/{a}/invoices/{i}` verifies access to `a` and never verifies that invoice `i` belongs to `a`.
- Admin routes protected by the user interface hiding them, by an unguessable path, or by a gateway rule that the internal service does not repeat.
- Role checks added per handler by hand, so new routes ship with none: look for routes missing the authorization decorator or middleware.
- Reliance on UUIDs as the control. Identifiers leak through logs, referrers, other endpoints and shared links.

## Defensive pattern

Deny by default: a route with no declared policy fails closed at startup or in CI. Put the object check in one place, either a policy function called with (subject, action, resource) after the resource is loaded, or a data access layer that always scopes queries by tenant and owner taken from the session. Return 404 for objects outside the caller's scope where disclosing existence matters, otherwise 403. Declare the required permission next to each route. Apply the same policy to every method, to batch and export endpoints, and to background jobs.

## Verification

Create two tenants with two users each and a fixture object per user in a test environment. For every route that takes an identifier, replay user A's request with user B's identifier, across tenants and within a tenant, for every HTTP method, and expect 403 or 404 with no data and no state change. Replay each admin request with a normal user's token, then with no token. Substitute the tenant identifier in headers and body while keeping A's token. Add a test that enumerates registered routes and fails when one has no policy.

## Primary references

- [OWASP API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [OWASP API5:2023 Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [MITRE CWE-639](https://cwe.mitre.org/data/definitions/639.html)
