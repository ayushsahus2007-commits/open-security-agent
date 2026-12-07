---
name: cybersec-web-api
description: "Review authorization, sessions, tenant boundaries and HTTP trust contracts."
---

# Web and API security review

1. Read the relevant route, middleware, service logic and storage query. Identify the actual control that owns each authorization decision.
2. Trace object ownership, tenant identity, session changes and caches. Consider alternate code paths including background jobs and webhooks.
3. Use normal regression tests with fictional inputs to verify the intended property. Record the source anchor, evidence gaps and competing explanations.

## Reference material

- [Multi-tenant isolation under concurrency, queues and pooling](references/apis-tenant-isolation.md)
- [Authorization by object, function and tenant in APIs: BOLA, IDOR and BFLA](references/apis-object-and-function-authorization.md)
- [OAuth 2.0, OIDC, JWT validation and token binding](references/apis-oauth-oidc.md)
- [Sessions, origin and browser-server trust boundaries](references/web-sessions-and-origins.md)
- [HTTP shared cache: cache poisoning, web cache deception and cache keys](references/web-http-cache.md)
- [SQL injection and parameter binding](references/web-sql-injection.md)
- [Cross-site scripting (XSS) and safe rendering](references/web-xss.md)
- [Server-side request forgery (SSRF) and outbound policy](references/web-ssrf.md)
- [OS command injection, argument injection and dynamic code execution](references/web-command-code-injection.md)
- [HTTP request smuggling and parser disagreement](references/web-request-smuggling.md)
- [Application authentication, password hashing, MFA and account recovery](references/identity-authn-mfa-recovery.md)
- [Passkeys, WebAuthn ceremony validation and session binding](references/identity-passkeys-webauthn-sessions.md)
- [CRLF and HTTP header injection, response splitting](references/web-header-injection-crlf.md)
- [CSV and spreadsheet formula injection in exports](references/web-csv-formula-injection.md)
- [HTTP parameter pollution and parser disagreement](references/web-http-parameter-pollution.md)
- [Regular expression denial of service (ReDoS)](references/apis-regex-denial-of-service.md)
- [SAML single sign-on: assertion and signature validation](references/identity-saml-sso-assertions.md)
