---
id: "web-sessions-and-origins"
domain: "web"
title: "Sessions, origin and browser-server trust boundaries"
source_url: "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"
source_version: "OWASP ASVS 5.0 V3.3 and V7 / OWASP Session Management Cheat Sheet / RFC 6265 and draft-ietf-httpbis-rfc6265bis"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-384", "CWE-614", "CWE-1004", "CWE-1275"]
owasp_ids: ["A07:2025", "A02:2025"]
asvs_chapters: ["V7", "V3"]
attack_ids: ["T1539", "T1550.004"]
related_ids: ["web-cors-csrf-browser-boundaries", "identity-authn-mfa-recovery", "apis-oauth-oidc", "identity-passkeys-webauthn-sessions"]
---
# Sessions, origin and browser-server trust boundaries

## Control objective

After login the session cookie is the credential. Whoever holds it, or can choose it for the victim, is the user until it expires. It is lost through a cookie readable by script, sent over plain HTTP, shared with weaker sibling hosts, fixed by an attacker before login, or never invalidated. Cookies do not follow the same-origin policy: they are scoped by domain and path, not by scheme and port, and sibling subdomains can write cookies for the parent domain. Inventory every cookie that carries authentication or authorization state, its attributes, the hosts under the same registrable domain, and each event that changes privilege.

## Architecture and review signals

- `Set-Cookie` for a session without `Secure`, without `HttpOnly`, or with no explicit `SameSite`. Browsers differ on the default, so an unset value is a finding.
- A `Domain` attribute on the session cookie. It widens the cookie to all subdomains, so a script flaw or takeover of any sibling host exposes or overwrites it.
- No `__Host-` prefix. A `__Host-` cookie is accepted only with `Secure`, with `Path=/` and with no `Domain`, so a subdomain or an HTTP response cannot plant it.
- Session fixation: the identifier issued before login is kept after login, or the application accepts an identifier from a URL parameter or one the server never issued.
- The same identifier kept across privilege changes: login, re-authentication, MFA step-up, role change, password or factor change.
- Logout that deletes the cookie in the browser but leaves the server-side session valid, and no absolute lifetime.
- `SameSite=None` on a session cookie with state-changing endpoints, or reliance on `Lax` while `GET` requests change state. `SameSite` compares sites, not origins, so sibling subdomains still count as same-site.

## Defensive pattern

Issue the session as `__Host-<name>` with `Secure; HttpOnly; Path=/; SameSite=Lax` and no `Domain`. Generate the identifier with a CSPRNG with at least 128 bits of entropy (ASVS 5.0 7.2.3). Issue a new identifier and terminate the old one on authentication and re-authentication (ASVS 7.2.4), and on any privilege or factor change. Enforce idle and absolute timeouts on the server and invalidate the record on logout. Keep `SameSite` as one layer and retain a token-based or `Origin` header check for state-changing requests.

## Verification

In a test environment, capture the `Set-Cookie` header and assert the name prefix and each attribute. Record the cookie value before login and after login, after MFA step-up and after a role change, and expect a different value each time with the old one rejected. From a sibling test subdomain, try to set the session cookie name with `Domain` set to the parent and confirm the browser refuses it for a `__Host-` name. Log out, replay the old cookie and expect 401 or a redirect to login.

## Primary references

- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP Application Security Verification Standard 5.0](https://owasp.org/www-project-application-security-verification-standard/)
- [MDN, Set-Cookie header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
- [IETF, Cookies: HTTP State Management Mechanism (rfc6265bis)](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/)
- [RFC 6265, HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc6265.html)
- [MITRE CWE-384](https://cwe.mitre.org/data/definitions/384.html)
