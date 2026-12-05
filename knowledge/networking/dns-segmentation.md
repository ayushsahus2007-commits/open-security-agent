---
id: "networking-dns-segmentation"
title: "DNSSEC, IPv6 and segmentation on routing networks"
domain: "networking"
subdomain: "dns-segmentation"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc4033.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["networking-tls-quic"]
cwe_ids: []
attack_ids: []
language: "en"
sha256: "5e226124275de436405cd60f3f34f0850a46230f04974f0b506135e2bcbae0ca"
---
# DNSSEC, IPv6 and segmentation on routing networks

## Technical overview and architecture

VLAN limits layer domains 2, ACL controls crossing, NAT translates addresses and BGP propagates range between networks. DNSSEC validates DNS data signed by trust chain.

## Prerequisites

Get zones, routes, VLANs, DHCPv4/v6, Router Advertisements, filters and resolver policy. Use own or synthesized network data.

## Invariants and trust boundaries

The IPv6 policy must be equivalent to IPv4. The DHCP/RA boundary distinguishes configuration origin and real route. DNSSEC depends on the DS/DNSKEY chain, validity and resolver policy.

## Failure classes, evidence, and false positives

VLAN with permissive routing maintains range. DNS change, incorrect clock and broken rollover can coexist with functional TCP. The observed AD bit outside of reliable channel has limited value.

## Authorized assessment and evidence interpretation

Correlate timestamps, TTL, response code, interface, applied ACL and resolver decisions. Compare a valid signed response with an expired signature fixture.

## Mitigation, contextual impact, and retesting

Validate RA/DHCP origins, use ACL and dual-stack telemetry and control prefix and import ads BGP. Retest range allowed and denied in both stacks. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

DNSSEC provides authenticity and integrity of DNS data, with separately treated confidentiality. Capture in a single hop limits assignment. See RFC 8200, 4271 and 8415.

## Primary references

- [Primary reference](https://www.rfc-editor.org/rfc/rfc4033.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc9000.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc8200.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc4271.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc8415.html)

## Related article

- [TLS 1.3, QUIC and confidence in proxies](tls-quic.md)
