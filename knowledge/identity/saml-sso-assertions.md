---
id: "identity-saml-sso-assertions"
domain: "identity"
title: "SAML single sign-on: assertion and signature validation"
source_url: "https://owasp.org/www-project-web-security-testing-guide/"
source_version: "OWASP WSTG 4.2 / OWASP SAML Security Cheat Sheet / PayloadsAllTheThings SAML Injection / OWASP Top 10:2025"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-347", "CWE-287", "CWE-290"]
owasp_ids: ["A07:2025"]
asvs_chapters: ["V6", "V7"]
attack_ids: ["T1606.002", "T1550"]
related_ids: ["apis-oauth-oidc", "identity-passkeys-webauthn-sessions", "web-xxe-unsafe-parsers", "offensive-web-application-assessment"]
---
# SAML single sign-on: assertion and signature validation

## Control objective

In SAML the identity provider signs an XML assertion that says who the user is, and the service provider trusts it only if the signature validates over the right element with the right key. The classic breaks are all in that check: XML signature wrapping, where a second unsigned assertion is added next to the signed one and the application reads the wrong one; accepting an assertion whose signature is absent or set to `none`; trusting any key in the message instead of the configured IdP key; and not binding the assertion to a request, audience, recipient and time window so it can be replayed (CWE-347, CWE-290). Because the parser and the signature checker can disagree about which element is signed, SAML also inherits XML parsing risks (see the XXE note). The objective is to confirm the service provider validates the signature over the exact element it consumes, with the pinned key, and enforces audience, recipient and expiry.

## Architecture and review signals

- A signature check that runs before a transform or canonicalisation that changes which element is consumed, or that validates a different element than the one read (signature wrapping).
- Assertions accepted with no signature, a `SignatureMethod` of `none`, or a signature over the response but not the assertion.
- Trust in the certificate embedded in the message (`KeyInfo`) rather than a pre-configured IdP certificate; no certificate rotation plan.
- Missing checks on `Audience`, `Recipient`, `NotOnOrAfter`, `InResponseTo`, and no replay cache.
- A hand-rolled or outdated SAML library, or XML parsing with external entities enabled.

## Defensive pattern

Use a maintained SAML library and validate the signature over the specific assertion element that is consumed, resolving the key only from the pre-configured IdP metadata. Reject unsigned or `none`-signed assertions and reject extra assertions. Enforce audience, recipient, destination, expiry and single-use (replay cache), and bind the response to the authentication request with `InResponseTo`. Disable external entities in the XML parser. Prefer OIDC for new integrations where possible.

## Verification

Confirm, at the service provider, that an assertion with a stripped signature, a wrapped second assertion, a self-signed key, a wrong audience, or an expired window is rejected, and that a replay is refused. Confirm the key comes from configured metadata, not the message. Keep the evidence to the rejection outcome, tested only against a system you are authorized to assess. Pair with the OAuth/OIDC and XXE notes.

## Primary references

- [OWASP SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [OWASP WSTG, Testing for SAML](https://owasp.org/www-project-web-security-testing-guide/)
- [MITRE CWE-347: Improper Verification of Cryptographic Signature](https://cwe.mitre.org/data/definitions/347.html)
- [MITRE CWE-290: Authentication Bypass by Spoofing](https://cwe.mitre.org/data/definitions/290.html)
