---
id: "foundations-protocols"
domain: "foundations"
title: "Communication protocols and consistency between parsers"
source_url: "https://www.rfc-editor.org/rfc/rfc9112.html"
source_version: "RFC 9112 / RFC 9110 / RFC 8446 / RFC 8259 / RFC 9413"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-444", "CWE-436", "CWE-130", "CWE-757", "CWE-841"]
owasp_ids: ["A04:2025", "A06:2025"]
asvs_chapters: ["V4", "V12"]
attack_ids: ["T1557", "T1190"]
related_ids: ["web-request-smuggling", "networking-tls-quic", "web-open-redirect-url-parsing", "foundations-theory-of-computation"]
---
# Communication protocols and consistency between parsers

## Control objective

A protocol is an agreement on framing, state and meaning. When two implementations on one path disagree about where a message ends, which duplicate field wins, which state permits which message or which version was negotiated, an attacker can have one component approve something that another executes differently. The cost is bypass of front-end controls, connections that mix users' traffic, algorithm downgrade and skipped authentication steps. Inventory every hop that parses and forwards (CDN, load balancer, gateway, sidecar, application server), every custom wire format, and every state machine (handshake, login, payment).

## Architecture and review signals

- Framing ambiguity in HTTP/1.1: both `Content-Length` and `Transfer-Encoding` present, repeated or malformed `Content-Length`, bare LF line endings, whitespace before the header colon; front end and back end built on different parsers.
- Binary formats that trust a declared length over the bytes received: lengths larger than the buffer, negative after conversion, or nested lengths that exceed the parent (CWE-130).
- Duplicate or ambiguous fields: repeated JSON member names (RFC 8259 notes that implementations differ), repeated query parameters or headers, names that differ only in case or Unicode form, where validator and consumer pick different occurrences.
- A signature verified over one representation while a different parse is consumed: data re-serialised after verification, token headers that select the key or algorithm.
- State machine gaps: a message accepted in a state where it should be impossible, such as application data before the handshake completes or the final step of a flow without the earlier ones; no default-reject transition.
- Negotiation without downgrade protection: version or cipher lists not covered by the final handshake MAC, silent retry with an older version.

## Defensive pattern

Reject ambiguous messages instead of repairing them (RFC 9413). RFC 9112 section 6.3 lets a server refuse a request carrying both `Transfer-Encoding` and `Content-Length` and requires the connection to be closed after the response. Normalise at the edge, forward a canonical re-serialised message, and use the same parser on both sides where possible. Verify signatures over the exact bytes that are then parsed, and pass only the verified parse result onward.

Write state machines as explicit transition tables with deny as the default. Authenticate the negotiation: TLS 1.3 covers the handshake transcript and places a downgrade sentinel in `ServerHello.random` (RFC 8446 section 4.1.3). Disable legacy versions instead of relying on fallback.

## Verification

In a test deployment with the real proxy chain, send one corpus of ambiguous messages (conflicting length headers, duplicate headers, duplicate JSON members, oversized declared lengths) to each hop directly and compare accept or reject decisions and parsed values; any disagreement is a finding. Drive each state machine with out-of-order and repeated messages using a stateful fuzzer and expect rejection with no state change. Offer only legacy versions with `openssl s_client -tls1_1` and expect the handshake to fail.

## Primary references

- [RFC 9112: HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html)
- [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)
- [RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- [RFC 8259: The JavaScript Object Notation (JSON) Data Interchange Format](https://www.rfc-editor.org/rfc/rfc8259.html)
- [RFC 9413: Maintaining Robust Protocols](https://www.rfc-editor.org/rfc/rfc9413.html)
- [CWE-436: Interpretation Conflict](https://cwe.mitre.org/data/definitions/436.html)
