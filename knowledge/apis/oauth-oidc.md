---
id: "apis-oauth-oidc"
title: "OAuth 2.0, OIDC, JWT and token link"
domain: "apis"
subdomain: "oauth-oidc"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc9700.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-object-and-function-authorization"]
cwe_ids: ["CWE-287", "CWE-345"]
attack_ids: []
language: "en"
sha256: "ad594287236d5718d493d9cf39f5d9d0dc7ba973a98587f1794d69aba6fd9ab4"
---
# OAuth 2.0, OIDC, JWT and token link

## Technical overview and architecture

Auth delegates access and OIDC adds identity. Tokens can be opaque or JWT. Resource server associates decision to audience, scope, and context of the issuer. mTLS offers certificate binding when adopted.

## Prerequisites

Identify issuer, public and confidential clients, redirect URIs, resource servers, JWKS, streams and token goals.

## Invariants and trust boundaries

Validation uses list of algorithms, key linked to issuer, audience, validity and expected type. Redirects must match the log. PKCE connects the code to the client. JWKS rotation needs planned window.

## Failure classes, evidence, and false positives

Token ID used as access token, audience confusion and clock out of sync may break the authorization. Kid header alone is insufficient to choose a key source.

## Authorized assessment and evidence interpretation

With synthetic keys and issuers, test acceptance of valid claims, expiration, different audience, different type and controlled rotation. Register only classified error and fictitious identifier.

## Mitigation, contextual impact, and retesting

Use policies separated by type of token, previously trusted metadata, refresh token protection, and adequate public or confidential validation. Retest retry and rotation without registering tokens. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

RFC 9700 is BCP, RFC 8725 treats JWT and RFC 8705 treats OAuth mTLS. Distinguishing local expiration of configuration divergence.

## Primary references

- [Primary reference](https://www.rfc-editor.org/rfc/rfc9700.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc8725.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc8705.html)
- [Additional reference](https://openid.net/specs/openid-connect-core-1_0.html)

## Related article

- [Authorization by object, function and tenant in APIs](object-and-function-authorization.md)
