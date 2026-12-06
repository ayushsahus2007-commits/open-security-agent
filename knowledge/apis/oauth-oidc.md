---
id: "apis-oauth-oidc"
domain: "apis"
title: "OAuth 2.0, OIDC, JWT validation and token binding"
source_url: "https://www.rfc-editor.org/rfc/rfc9700.html"
source_version: "RFC 9700 (OAuth 2.0 Security BCP) / RFC 8725 / RFC 9449 / RFC 8705 / RFC 8628 / OpenID Connect Core 1.0 / ASVS 5.0 V9, V10"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-287", "CWE-345", "CWE-347", "CWE-601", "CWE-352", "CWE-294"]
owasp_ids: ["A07:2025", "A01:2025", "A04:2025"]
asvs_chapters: ["V9", "V10"]
attack_ids: ["T1528", "T1550.001"]
related_ids: ["identity-authn-mfa-recovery", "web-open-redirect-url-parsing", "web-sessions-and-origins", "identity-passkeys-webauthn-sessions"]
---
# OAuth 2.0, OIDC, JWT validation and token binding

## Control objective

OAuth and OpenID Connect fail at the edges of the flow: an authorization code or token delivered to the wrong party, a token accepted by a service it was not issued for, a signature that is not checked, or a stolen bearer token replayed until it expires. Inventory every client, authorization server and resource server, the grant types enabled, token lifetimes, and where refresh tokens are stored.

## Architecture and review signals

- Redirect URI validation by prefix, substring, wildcard or regular expression. RFC 9700 requires exact string matching; only a native app's loopback port may vary.
- Authorization code flow without PKCE, with `code_challenge_method=plain`, or a server that redeems a code issued with a challenge when no `code_verifier` is sent.
- Missing or static `state`, or an OIDC `nonce` not bound to the browser session.
- A resource server that verifies the signature but not `iss`, `aud` and `exp`, or that accepts an ID token as an access token.
- JWT libraries that take the algorithm from the token header: `alg: none` accepted, an RSA public key used as an HMAC secret when `HS256` arrives where `RS256` was expected (algorithm confusion), or keys fetched from token-supplied `jku`, `x5u` or `jwk` headers.
- The implicit grant (`response_type=token`) or the password grant still enabled (RFC 9700: should not and must not be used), and refresh tokens for public clients that are neither rotated nor sender-constrained.
- Device authorization grant (RFC 8628) open to any client. It is a phishing vehicle because the victim enters a `user_code` on the real identity provider.

## Defensive pattern

Use the authorization code flow with PKCE `S256` for every client, exact redirect URI matching, and a per-request `state` bound to the session. With several authorization servers, check the `iss` authorization response parameter (RFC 9207) to stop mix-up. For JWT validation follow RFC 8725: fix the allowed algorithms and the key per issuer in code, reject `none`, and validate `iss`, `aud` and `exp` on every request. Clients check that the ID token `aud` is their own `client_id` and compare `nonce`.

Rotate refresh tokens on each use and revoke the whole token family when a used one is presented again, or sender-constrain them. Bind high-value API tokens to the client with DPoP (RFC 9449, a `cnf.jkt` claim plus a per-request proof) or mutual TLS (RFC 8705, `cnf.x5t#S256`). Disable the device flow for clients that do not need it.

## Verification

In a test tenant, send an authorization request with a `redirect_uri` that differs by one path segment and by a sibling subdomain, and expect rejection. Redeem a code with a wrong and then a missing `code_verifier` and expect `invalid_grant`. Present tokens with `alg` set to `none`, with `HS256` signed using the public key, with a wrong `aud` and a wrong `iss`, and expect 401 each time. Replay a used refresh token and confirm the family is revoked. Replay a DPoP-bound access token without a proof and expect 401.

## Primary references

- [RFC 9700, Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700.html)
- [RFC 8725, JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html)
- [RFC 7636, Proof Key for Code Exchange](https://www.rfc-editor.org/rfc/rfc7636.html)
- [RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449.html)
- [RFC 8705, OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens](https://www.rfc-editor.org/rfc/rfc8705.html)
- [RFC 8628, OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628.html)
- [RFC 9207, OAuth 2.0 Authorization Server Issuer Identification](https://www.rfc-editor.org/rfc/rfc9207.html)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [MITRE CWE-347](https://cwe.mitre.org/data/definitions/347.html)
