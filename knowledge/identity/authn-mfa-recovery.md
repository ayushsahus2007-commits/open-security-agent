---
id: "identity-authn-mfa-recovery"
domain: "identity"
title: "Application authentication, password hashing, MFA and account recovery"
source_url: "https://owasp.org/www-project-application-security-verification-standard/"
source_version: "OWASP ASVS 5.0 V6 & V7 / NIST SP 800-63B"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-287", "CWE-306", "CWE-307", "CWE-640", "CWE-916"]
owasp_ids: ["A04:2025", "A07:2025"]
asvs_chapters: ["V6", "V7"]
attack_ids: ["T1110"]
related_ids: ["apis-oauth-oidc", "web-sessions-and-origins"]
---
# Application authentication, password hashing, MFA and account recovery

## Control objective

Authentication flaws frequently hide in secondary flows rather than the primary login form: password reset, magic links, email/phone change, MFA enrollment/recovery, invite acceptance, and session rotation. Audit the full credential and session lifecycle from registration through revocation.

## Architecture and review signals

- Passwords hashed with fast digests (MD5, SHA-256) or unkeyed/unsalted hashes instead of memory-hard KDFs (Argon2id, scrypt, or properly parameterized bcrypt).
- Missing authentication middleware on internal, admin, or GraphQL/RPC routes (CWE-306), or fail-open auth guards when an identity provider times out.
- Password-reset or magic-link tokens that are predictable, long-lived, reusable after consumption, stored in plaintext in the database, or generated using untrusted `Host` headers.
- MFA bypasses: step-skipping directly to post-MFA endpoints, unlimited OTP brute-force attempts, missing session regeneration upon login/privilege elevation (session fixation), or active sessions surviving password reset.
- Observable account enumeration via divergent error messages, HTTP status codes, or response timing on login, registration, and password recovery.

## Defensive pattern

Hash passwords with Argon2id (or scrypt) with unique per-user salts. Issue single-use, high-entropy (at least 128 bits), short-lived recovery tokens stored only as SHA-256 hashes in the database. Rotate session identifiers on authentication and privilege changes, and invalidate all active sessions on password reset or MFA disable. Enforce per-account and per-IP throttling on login and OTP verification, prefer phishing-resistant WebAuthn/Passkeys or TOTP over SMS, and keep auth error responses uniform.

## Verification

Write integration tests verifying: unauthenticated access to protected routes returns 401/403, login rotates the session ID, a password-reset token works once and fails on reuse, password change invalidates prior sessions, and repeated invalid OTP/login attempts hit rate limiting.

## Primary references

- [OWASP ASVS 5.0 V6 Authentication](https://owasp.org/www-project-application-security-verification-standard/)
- [NIST SP 800-63B Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [MITRE CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- [MITRE CWE-640](https://cwe.mitre.org/data/definitions/640.html)
