---
id: "web-open-redirect-url-parsing"
domain: "web"
title: "Open redirects, URL parser differentials and host header trust"
source_url: "https://cwe.mitre.org/data/definitions/601.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V2"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-601", "CWE-20", "CWE-436"]
owasp_ids: ["A01:2025"]
asvs_chapters: ["V3", "V10"]
attack_ids: ["T1566.002"]
related_ids: ["apis-oauth-oidc", "web-ssrf"]
---
# Open redirects, URL parser differentials and host header trust

## Control objective

Unvalidated redirects and inconsistent URL/Host parsing enable phishing from trusted domains, OAuth authorization-code theft via `redirect_uri`, password-reset link poisoning, and SSRF allowlist bypasses. Audit every login/logout `next` or `returnUrl` parameter, OAuth callback validator, email link generator, and reverse-proxy `Host` / `X-Forwarded-Host` header consumer.

## Architecture and review signals

- Redirect targets checked with `startswith("/")` alone, which still permits protocol-relative URLs (`//evil.example`) or backslash variants (`/\evil.example`) normalized by browsers.
- Allowlist checks using substring or prefix matching (`url.startswith("https://app.example")`), which match `https://app.example.attacker.test` or `https://app.example@attacker.test`.
- Generating password-reset, magic-link, or webhook callback URLs directly from the request `Host` or `X-Forwarded-Host` header without validating against a configured canonical base URL.

## Defensive pattern

Use opaque route identifiers or strictly relative paths parsed with a standards-compliant URL parser: require empty scheme and empty netloc, disallow backslashes and control characters, and verify the path begins with a single `/` not followed by `/` or `\`. For external allowlists, compare parsed `scheme`, `hostname`, and `port` exactly. Always build absolute application links (password resets, OAuth callbacks) from a static, configuration-owned `APP_BASE_URL`, never from request headers.

## Verification

Add unit tests for redirect and callback validators covering `//evil.test`, `/\evil.test`, `https://app.example.evil.test`, `https://app.example@evil.test`, and `javascript:` schemes, asserting all are rejected while `/dashboard?tab=1` succeeds. Verify password-reset link generation ignores a spoofed `Host` / `X-Forwarded-Host` header.

## Primary references

- [MITRE CWE-601](https://cwe.mitre.org/data/definitions/601.html)
- [OWASP Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
