---
id: "web-cors-csrf-browser-boundaries"
domain: "web"
title: "CORS, CSRF, clickjacking, postMessage and CSP browser boundaries"
source_url: "https://cwe.mitre.org/data/definitions/942.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V3"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-942", "CWE-352", "CWE-1021", "CWE-346"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V3"]
attack_ids: []
related_ids: ["web-sessions-and-origins", "web-xss"]
---
# CORS, CSRF, clickjacking, postMessage and CSP browser boundaries

## Control objective

Modern browser isolation relies on exact origin boundaries. Misconfigured CORS policies, missing CSRF defenses, permissive framing headers, or unvalidated `window.postMessage` handlers let an untrusted origin read authenticated responses or trigger state-changing actions in a victim's browser session.

## Architecture and review signals

- CORS middleware reflecting the incoming `Origin` header into `Access-Control-Allow-Origin` alongside `Access-Control-Allow-Credentials: true`, trusting `null` origin, or using flawed regex matching (missing anchors or unescaped dots).
- State-changing endpoints relying solely on ambient cookies without anti-CSRF tokens, `Sec-Fetch-Site` verification, or `SameSite=Lax/Strict`, or accepting state changes via `GET`.
- Missing `Content-Security-Policy` (`frame-ancestors 'none'` / strict script nonces) and `X-Frame-Options`, allowing UI redressing/clickjacking.
- `window.addEventListener("message", ...)` listeners that omit `event.origin` exact matching or `postMessage(..., "*")` calls transmitting tokens/PII.

## Defensive pattern

Maintain an explicit, exact-match allowlist of trusted origins for CORS and never combine credentialed CORS with wildcards, reflected origins, or `null`. Enforce anti-CSRF protection (synchronizer token or double-submit with `SameSite` + `Sec-Fetch-Site` checks) on all cookie-authenticated mutations. Set `Content-Security-Policy` with strict `script-src` and `frame-ancestors`, and validate exact `event.origin` and message schema on every `postMessage` receiver.

## Verification

Write HTTP integration tests sending requests with an untrusted `Origin`, a `null` origin, and a substring-spoofed origin (e.g., `https://trusted.example.evil.test`) and assert no `Access-Control-Allow-Origin` header is echoed. Verify state-changing requests without CSRF token or with cross-site `Sec-Fetch-Site` are rejected, and check `frame-ancestors` in response headers.

## Primary references

- [MITRE CWE-942](https://cwe.mitre.org/data/definitions/942.html)
- [MITRE CWE-352](https://cwe.mitre.org/data/definitions/352.html)
- [OWASP ASVS 5.0 V3 Web Frontend Security](https://owasp.org/www-project-application-security-verification-standard/)
