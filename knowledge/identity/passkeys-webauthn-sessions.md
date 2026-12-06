---
id: "identity-passkeys-webauthn-sessions"
domain: "identity"
title: "Passkeys, WebAuthn ceremony validation and session binding"
source_url: "https://w3c.github.io/webauthn/"
source_version: "W3C Web Authentication Level 3 / NIST SP 800-63B-4 / ASVS 5.0 V6, V7"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-287", "CWE-294", "CWE-308", "CWE-346", "CWE-384", "CWE-640"]
owasp_ids: ["A07:2025"]
asvs_chapters: ["V6", "V7"]
attack_ids: ["T1557", "T1621", "T1111", "T1539"]
related_ids: ["identity-authn-mfa-recovery", "web-sessions-and-origins", "apis-oauth-oidc"]
---
# Passkeys, WebAuthn ceremony validation and session binding

## Control objective

A passkey resists phishing only if the server validates the whole WebAuthn ceremony and no weaker path reaches the same account. Inventory registration and authentication endpoints, the WebAuthn library and its options, every fallback and recovery flow, and how the session is issued and bound after login.

## Architecture and review signals

- Server code that parses `clientDataJSON` but does not compare `challenge` with a single-use, server-stored value, does not check `type` (`webauthn.create` or `webauthn.get`), or matches `origin` by suffix or substring instead of an exact allowlist.
- `rpIdHash` in authenticator data not compared with the SHA-256 of the expected RP ID, or an RP ID set to a broad registrable domain shared with untrusted subdomains.
- `userVerification: "required"` requested but the UV flag never checked on the server.
- Signature counter and the backup eligibility (BE) and backup state (BS) flags ignored, so the server cannot tell a synced passkey from a device-bound one.
- Attestation requested as `direct` with no policy for the result.
- Recovery by email link, SMS code or support desk that bypasses the passkey, or a password login that stays enabled.
- Session cookie without `Secure`, `HttpOnly` and `SameSite`, no identifier rotation at login, no re-authentication before sensitive actions.

## Defensive pattern

Use a maintained WebAuthn server library and assert its checks in tests: exact origin, exact RP ID hash, fresh challenge consumed once, UP flag set, UV flag set when required, signature valid under the stored public key. Store BE, BS and the counter per credential. If a non-zero counter does not increase, treat it as a possible clone and require step-up. Use `attestation: "none"` for consumer accounts; for high-assurance use, require attestation and an allowlist of authenticator models.

NIST SP 800-63B-4 requires verifiers to offer a phishing-resistant option at AAL2 and requires a phishing-resistant authenticator with a non-exportable key at AAL3, so synced passkeys are not permitted at AAL3. TOTP codes and push approvals are not phishing-resistant: an adversary-in-the-middle proxy relays them. Make recovery need a second registered passkey, a stored recovery code or identity re-proofing. After login, rotate the session identifier, set a `__Host-` prefixed cookie with `Secure; HttpOnly; SameSite=Lax` or stricter, keep lifetimes short, and bind the session to a device key with Device Bound Session Credentials where the browser supports it.

## Verification

With a virtual authenticator in a test environment, replay a captured assertion and expect rejection. Submit an assertion whose `origin` is a look-alike host, one with a tampered `rpIdHash`, one with the UV flag cleared, and one with a stale challenge; all must fail. Walk each recovery flow and confirm none grants a session with only email or SMS control. Copy a session cookie to another browser profile and confirm sensitive operations ask for re-authentication.

## Primary references

- [W3C Web Authentication: An API for accessing Public Key Credentials, Level 3](https://w3c.github.io/webauthn/)
- [NIST SP 800-63B-4, Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [NIST SP 800-63B-4, Syncable Authenticators](https://pages.nist.gov/800-63-4/sp800-63b/syncable/)
- [FIDO Alliance, Passkeys](https://fidoalliance.org/passkeys/)
- [passkeys.dev, Terms](https://passkeys.dev/docs/reference/terms/)
- [CISA, Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf)
- [W3C Device Bound Session Credentials (editor's draft)](https://w3c.github.io/webappsec-dbsc/)
- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [MITRE ATT&CK T1557, Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/)
