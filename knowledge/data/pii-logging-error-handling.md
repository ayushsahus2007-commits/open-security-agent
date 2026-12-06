---
id: "data-pii-logging-error-handling"
domain: "data"
title: "PII protection, logging hygiene, error handling and debug exposure"
source_url: "https://cwe.mitre.org/data/definitions/532.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V14 & V16"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-532", "CWE-209", "CWE-359", "CWE-200"]
owasp_ids: ["A02:2025", "A09:2025", "A10:2025"]
asvs_chapters: ["V13", "V14", "V16"]
attack_ids: []
related_ids: ["detection-detection-contract", "supply-chain-ci-secrets"]
---
# PII protection, logging hygiene, error handling and debug exposure

## Control objective

Operational telemetry and error responses frequently become secondary data-leakage channels. Audit structured loggers, exception handlers, APM/tracing exporters, frontend bundles, and build artifacts to ensure credentials, tokens, PII, and internal architecture details never leak into logs, browser responses, or public assets.

## Architecture and review signals

- Middleware logging full HTTP headers (`Authorization`, `Cookie`, `X-API-Key`), query strings containing tokens, or raw request/response bodies.
- Unhandled exception responses returning stack traces, SQL errors, file paths, or framework debug pages (`DEBUG=True`, GraphQL stack traces, Spring Actuator/Swagger exposed publicly).
- Production frontend builds shipping public JavaScript source maps, `.env` files, `.git` directories, or embedded server-side API keys.
- Unsanitized user strings written into line-delimited logs (log injection/forging) or missing retention/deletion workflows for regulated PII.

## Defensive pattern

Implement centralized structured logging with an explicit allowlist of logged fields and automated redaction filters for secrets, session tokens, and sensitive PII. Return generic, correlation-ID-tagged error payloads to external clients while recording diagnostic details strictly in access-controlled internal telemetry. Disable debug endpoints and source maps in production builds, and fail closed on unhandled exceptions.

## Verification

Write tests triggering an application error and inspecting both the HTTP response and captured log output using inert sentinel values (for example `BEARER_SENTINEL_123` and `PII_EMAIL_SENTINEL`): assert that the HTTP response exposes only a generic error + correlation ID and that the captured log redacts all secret sentinels.

## Primary references

- [MITRE CWE-532](https://cwe.mitre.org/data/definitions/532.html)
- [MITRE CWE-209](https://cwe.mitre.org/data/definitions/209.html)
- [OWASP ASVS 5.0 V16 Security Logging and Error Handling](https://owasp.org/www-project-application-security-verification-standard/)
