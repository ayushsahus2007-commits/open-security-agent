---
id: "offensive-web-application-assessment"
domain: "offensive"
title: "Web application assessment: the OWASP testing methodology"
source_url: "https://owasp.org/www-project-web-security-testing-guide/"
source_version: "OWASP WSTG 4.2 / OWASP Top 10:2025 / OWASP ASVS 5.0 / MITRE ATT&CK v20.1"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-284", "CWE-89", "CWE-639"]
owasp_ids: ["A01:2025", "A05:2025", "A07:2025"]
asvs_chapters: ["V8"]
attack_ids: ["T1190", "T1133", "T1078"]
related_ids: ["offensive-active-enumeration-service-discovery", "web-ssrf", "web-path-traversal-file-upload", "web-sessions-and-origins", "apis-object-and-function-authorization", "apis-oauth-oidc"]
---
# Web application assessment: the OWASP testing methodology

## Control objective

A web assessment is a structured walk through the application's trust boundaries, not a scan: map the surface, then test each class of control against the OWASP Web Security Testing Guide — configuration, identity and authentication, session management, authorization, input validation, business logic, client-side, and cryptography in transit and at rest. The exploitable condition is almost always a missing or wrong server-side check, not a client-side one. Exploiting a public-facing application (ATT&CK T1190) and abusing valid accounts or external services (T1078, T1133) are the most common initial-access routes, so this methodology is usually where the largest risk reduction sits.

## Architecture and review signals

- Access control enforced in the UI or the client while the server trusts an object or function identifier from the request (broken object- and function-level authorization: IDOR, BOLA, BFLA — see the API authorization note). This is the top category of the OWASP Top 10:2025.
- Injection where untrusted input reaches an interpreter without parameterization: SQL and NoSQL, OS command, LDAP, template and ORM (CWE-89 and relatives).
- Authentication and session weaknesses: credential-stuffing exposure, weak reset flows, tokens not rotated on privilege change, and sessions not bound to the client (see the sessions-and-origins and OAuth notes).
- Server-side request forgery, path traversal, unrestricted upload and unsafe deserialization that turn an input into reach into internal systems (see the SSRF, path-traversal and related notes).
- Business-logic flaws a scanner cannot see: workflow steps out of order, negative quantities, races on balance or quota, and trust in client-calculated prices.

## Defensive pattern

Enforce every authorization decision on the server against the authenticated principal, keyed to a non-guessable identity, and deny by default. Parameterize all interpreter calls and validate input against an allowlist by type and range. Centralize authentication on a vetted identity provider; rotate session and token material on authentication and on privilege change, and resist credential stuffing with rate control and phishing-resistant MFA. Constrain outbound requests with an SSRF allowlist, canonicalize and confine file paths, and avoid deserializing untrusted data into live objects. Model business-critical flows explicitly and enforce their invariants transactionally.

## Verification

Test to the WSTG checklist and tie each finding to an ASVS requirement and an OWASP Top 10:2025 category so coverage is measurable. Prove each finding with a minimal, non-destructive request and response that shows the server accepting what it should reject; do not exfiltrate real data beyond what proves the point. For access-control findings, demonstrate one authorized principal reaching another principal's object or function. Re-test after remediation and keep the before-and-after evidence. The toolkit's form-review and browser-review tools read a single authorized page as data to capture client-side signals without executing against a live target.

## Primary references

- [OWASP Web Security Testing Guide (WSTG)](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Top 10:2025](https://owasp.org/Top10/)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [MITRE ATT&CK T1190, Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [MITRE CWE-284: Improper Access Control](https://cwe.mitre.org/data/definitions/284.html)
