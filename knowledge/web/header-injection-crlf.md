---
id: "web-header-injection-crlf"
domain: "web"
title: "CRLF and HTTP header injection, response splitting"
source_url: "https://owasp.org/www-community/attacks/HTTP_Response_Splitting"
source_version: "OWASP WSTG 4.2 (WSTG-INPV-16) / PayloadsAllTheThings CRLF Injection / OWASP Top 10:2025"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-93", "CWE-113", "CWE-644"]
owasp_ids: ["A05:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1190"]
related_ids: ["web-open-redirect-url-parsing", "web-sessions-and-origins", "web-http-cache", "offensive-source-to-sink-taint-slicing"]
---
# CRLF and HTTP header injection, response splitting

## Control objective

A carriage return and line feed (`\r\n`) end a line in HTTP. When untrusted input is written into a response header, a redirect `Location`, a `Set-Cookie`, a log line or an onward request without stripping those bytes, the attacker ends the current header and adds their own: a second header, a forged cookie, a cache-splitting body, or a smuggled line in a log (CWE-93, CWE-113). The fix is not to escape but to refuse: a header value with a control character is never legitimate. The review objective is to find every place a request value reaches a header or a log and confirm the framework rejects line breaks there.

## Architecture and review signals

- Redirect targets, `Set-Cookie` values, `Content-Disposition` filenames, custom response headers, and e-mail headers built by string concatenation from request data.
- Hand-rolled HTTP clients or header maps that accept raw strings, rather than a library that validates header values (modern WSGI, Node and Go servers reject `\r\n` in a header; old versions and manual sockets do not).
- Log lines that interpolate request fields without encoding, letting an attacker forge or split log entries (log injection, CWE-117).
- Values that pass through URL or Base64 decoding before reaching a header, so the control characters appear only after decoding.

## Defensive pattern

Set headers only through a framework API that rejects or percent-encodes control characters, and never concatenate request data into a raw header or status line. For redirects, validate the target against an allowlist and reject any value containing a control character. Encode request data before it enters a log, or log structured fields. Keep the HTTP stack current, because the validation lives there.

## Verification

For each header built from input, submit a value containing encoded and raw `\r\n` and confirm the server rejects it or strips the control characters rather than emitting a second header. Check redirects, cookies, filenames and any reflected header. Confirm logs encode request fields. Use the taint slice to list request data reaching header-set and redirect calls, then confirm each at its call site; keep the proof to the refused request, not an injected payload.

## Primary references

- [OWASP, HTTP Response Splitting](https://owasp.org/www-community/attacks/HTTP_Response_Splitting)
- [OWASP WSTG, Testing for HTTP Splitting and Smuggling](https://owasp.org/www-project-web-security-testing-guide/)
- [MITRE CWE-93: Improper Neutralization of CRLF Sequences](https://cwe.mitre.org/data/definitions/93.html)
- [MITRE CWE-113: HTTP Response Splitting](https://cwe.mitre.org/data/definitions/113.html)
- [PortSwigger Web Security Academy, HTTP response header injection](https://portswigger.net/web-security)
