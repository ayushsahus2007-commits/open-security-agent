---
id: "networking-tls-quic"
domain: "networking"
title: "TLS 1.3, QUIC and trust in proxies"
source_url: "https://www.rfc-editor.org/rfc/rfc8446.html"
source_version: "RFC 8446 (TLS 1.3) / RFC 9000 and RFC 9001 (QUIC) / RFC 8470 (early data in HTTP) / RFC 7239 (Forwarded) / ASVS 5.0 V12"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-295", "CWE-294", "CWE-319", "CWE-348"]
owasp_ids: ["A04:2025", "A02:2025"]
asvs_chapters: ["V12"]
attack_ids: ["T1557", "T1040"]
related_ids: ["cryptography-post-quantum-migration", "cryptography-tls-configuration-certificate-lifecycle", "networking-dns-segmentation", "web-request-smuggling"]
---
# TLS 1.3, QUIC and trust in proxies

## Control objective

A padlock at the edge says nothing about the hops behind it. Traffic is decrypted at a CDN or load balancer and may continue to the origin in clear text or over TLS that validates nothing; the origin then trusts headers any client can set. TLS 1.3 early data and QUIC also change replay and filtering assumptions. Inventory every TCP 443 and UDP 443 listener, each hop that terminates TLS, its protocol versions and certificate checks, and the headers the application uses for client identity.

## Architecture and review signals

- Edge-to-origin connections over plain HTTP, or over TLS with verification disabled (`proxy_ssl_verify off`, `InsecureSkipVerify: true`, `verify=False`).
- An origin reachable directly from the internet, so the edge controls (WAF, authentication, rate limits) can be bypassed.
- Application logic that reads `X-Forwarded-For`, `Forwarded` or `X-Forwarded-Proto` from any peer instead of only from a configured list of trusted proxy addresses.
- TLS 1.3 0-RTT enabled for requests that change state. RFC 8446 gives early data no built-in replay protection.
- TLS 1.0 or 1.1 still offered, or mutual TLS that validates the chain but never checks the client certificate name.
- HTTP/3 advertised by `Alt-Svc` while firewall, logging and inspection rules cover only TCP. QUIC runs over UDP and carries its own TLS 1.3 handshake (RFC 9001).
- Inspection that relies on reading QUIC Initial packets. Their keys derive from public values, and the rest of the connection is opaque.

## Defensive pattern

Use TLS 1.3 on every hop including edge to origin, with 1.2 only for documented clients. The edge must validate the origin certificate chain and name; the origin should accept connections only from the edge, by network allow list and by mutual TLS with a pinned client identity. Rebuild forwarding headers at the first trusted proxy, strip client-supplied copies, and configure the framework's trusted proxy list.

Disable 0-RTT by default; if it is needed, accept early data only for idempotent requests, forward the `Early-Data: 1` header from the edge, and let the origin answer `425 Too Early` (RFC 8470). For QUIC, keep address validation and Retry enabled; RFC 9000 limits a server to three times the bytes received before the client address is validated. Apply the same logging and rate limits to UDP 443 as to TCP 443. Against later decryption of recorded traffic, plan hybrid key exchange (the `X25519MLKEM768` group); see the cryptography note on quantum-resistant migration.

## Verification

In a test environment, run `openssl s_client -connect host:443 -tls1_1` and expect failure, then `-tls1_3` and expect success. Give the origin a self-signed certificate and confirm the edge returns a gateway error. Connect to the origin address directly and expect refusal. Send a forged `X-Forwarded-For` through the edge and check that the application logs the real peer. Replay a captured 0-RTT POST in the lab and confirm it is rejected or answered with 425. Run `curl --http3 -v https://host/` and verify the request appears in the same logs.

## Primary references

- [RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- [RFC 9000, QUIC: A UDP-Based Multiplexed and Secure Transport](https://www.rfc-editor.org/rfc/rfc9000.html)
- [RFC 9001, Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001.html)
- [RFC 8470, Using Early Data in HTTP](https://www.rfc-editor.org/rfc/rfc8470.html)
- [RFC 7239, Forwarded HTTP Extension](https://www.rfc-editor.org/rfc/rfc7239.html)
- [RFC 9114, HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html)
- [IETF draft, Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
