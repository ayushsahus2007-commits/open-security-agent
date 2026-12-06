---
id: "web-request-smuggling"
domain: "web"
title: "HTTP request smuggling and parser disagreement"
source_url: "https://www.rfc-editor.org/rfc/rfc9112.html"
source_version: "RFC 9112 / OWASP WSTG / ASVS 5.0 V4"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-444", "CWE-436"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V4"]
attack_ids: ["T1190"]
related_ids: ["web-http-cache", "web-sessions-and-origins", "networking-tls-quic"]
---
# HTTP request smuggling and parser disagreement

## Control objective

When a front-end proxy and a back-end server disagree about where one request ends, an attacker can hide a second request inside the first. The hidden request is processed with another user's connection, which bypasses front-end access controls, poisons caches and captures other users' requests. Check every hop that parses HTTP between the client and the application.

## Architecture and review signals

- A chain of different HTTP implementations: CDN, load balancer, reverse proxy, API gateway, application server. Each pair that reuses back-end connections is a candidate.
- CL.TE and TE.CL: a request carries both `Content-Length` and `Transfer-Encoding`, and the two hops honour different headers. Obfuscated variants (`Transfer-Encoding: xchunked`, a space before the colon, a duplicate header) make one hop ignore it.
- HTTP/2 downgrade: the front end accepts HTTP/2 and rewrites to HTTP/1.1 for the back end, trusting a `content-length` or injected `transfer-encoding` header, or header names and values that contain CR or LF.
- CL.0 and client-side desync: a back end ignores the body of a request to an endpoint that does not expect one, so the body is read as the next request.
- Front-end rules that the back end re-evaluates differently: path normalisation, duplicate `Host` headers, absolute-form request targets.
- Access controls, authentication headers or tenant routing enforced only at the proxy.

## Defensive pattern

Use HTTP/2 end to end where possible, or have the front end normalise every request and reject ambiguous ones: both length headers present, malformed chunked encoding, invalid characters in header names or values. Configure every hop to reject rather than repair. Do not reuse a back-end connection after a request that failed to parse. Enforce authorization in the application as well as at the edge, and do not trust identity headers unless the proxy strips client-supplied copies. Keep proxy and server software current, since most fixes are parser changes.

## Verification

In a test environment only, send a request with conflicting `Content-Length` and `Transfer-Encoding` to each front end and confirm a 400 response and a closed connection. Repeat through the HTTP/2 front end with a mismatched `content-length`. Confirm a client-supplied identity header never reaches the application. Check that a restricted path is still denied when requested directly from the back end with the proxy bypassed.

## Primary references

- [RFC 9112, HTTP/1.1 message framing](https://www.rfc-editor.org/rfc/rfc9112.html)
- [PortSwigger Web Security Academy, HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [MITRE CWE-444](https://cwe.mitre.org/data/definitions/444.html)
