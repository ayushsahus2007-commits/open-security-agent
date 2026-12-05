---
name: cybersec-web-api
description: "Review authorization, sessions, tenant boundaries and HTTP trust contracts."
---

# Web and API security review

1. Read the relevant route, middleware, service logic and storage query. Identify the actual control that owns each authorization decision.
2. Trace object ownership, tenant identity, session changes and caches. Consider alternate code paths including background jobs and webhooks.
3. Use normal regression tests with fictional inputs to verify the intended property. Record the source anchor, evidence gaps and competing explanations.

## Reference material

- [Concurrent tenant isolation](references/apis-tenant-isolation.md)
- [Object and function authorization](references/apis-object-and-function-authorization.md)
- [OAuth, OIDC and token binding](references/apis-oauth-oidc.md)
- [Sessions and browser origin](references/web-sessions-and-origins.md)
- [HTTP parsers and shared caching](references/web-http-cache.md)
