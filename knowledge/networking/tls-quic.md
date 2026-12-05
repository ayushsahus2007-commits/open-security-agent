---
id: "networking-tls-quic"
title: "TLS 1.3, QUIC and confidence in proxies"
domain: "networking"
subdomain: "tls-quic"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc8446.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["networking-dns-segmentation"]
cwe_ids: ["CWE-295"]
attack_ids: []
language: "en"
sha256: "d5804fbd54e374e4fc756ee199f77bdc9c3e1cb483a518691ddb1fa33437edbd"
---
# TLS 1.3, QUIC and confidence in proxies

## Technical overview and architecture

TLS authenticates endpoints and derives keys per session. QUIC integrates the TLS handleshake and protects transport over UDP. The edge certificate identifies a distinct boundary from the edge→origin stretch.

## Prerequisites

Inventory listers TCP/UDP, versions, TLS tickets, certificates and hops ending TLS. Separate passive capture, edge metrics and service events.

## Invariants and trust boundaries

ALPN must be compatible in each hop. 0-RTT depends on anti-replay policy and secure semantics. mTLS needs to validate chain, name and key purpose at the point it authorizes.

## Failure classes, evidence, and false positives

Resumption session, fallback to TCP, corporate interception and packet loss can produce different traits. Lack of complete handshake in capture can be resumption. NAT can change the tuple without changing the QUIC connection.

## Authorized assessment and evidence interpretation

Correlate negotiation, ALPN, session resumption and request ID in both hops. In your own environment, use an idempotent read transaction and check the chosen path without modifying the service.

## Mitigation, contextual impact, and retesting

Disable early data for operations in effect, protect the channel to the origin and monitor certificate age. Retest new and resumed connections and confirm the observed configuration on each side. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

Filtered UDP/443 may look like TLS regression. Transport encryption limits what a capture reveals. See also RFC 9000 and RFC 9001.

## Primary references

- [Primary reference](https://www.rfc-editor.org/rfc/rfc8446.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc9000.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc8200.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc4271.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc8415.html)

## Related article

- [DNSSEC, IPv6 and segmentation on routing networks](dns-segmentation.md)
