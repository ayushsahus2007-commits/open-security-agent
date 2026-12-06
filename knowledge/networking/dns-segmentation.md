---
id: "networking-dns-segmentation"
domain: "networking"
title: "DNSSEC, IPv6 and segmentation on routed networks"
source_url: "https://www.rfc-editor.org/rfc/rfc9364.html"
source_version: "RFC 9364 (DNSSEC, BCP 237) / RFC 4033 and 4035 / RFC 6105 (RA-Guard) / RFC 6811 (BGP origin validation) / NIST SP 800-81-2 / NIST SP 800-207"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-345", "CWE-923", "CWE-284"]
owasp_ids: ["A02:2025", "A01:2025"]
asvs_chapters: ["V12", "V13"]
attack_ids: ["T1557", "T1071.004", "T1584.002", "T1021"]
related_ids: ["networking-tls-quic", "networking-oracle-listener", "foundations-network-semantics", "web-ssrf"]
---
# DNSSEC, IPv6 and segmentation on routed networks

## Control objective

Three assumptions fail quietly on real networks: that a DNS answer is authentic, that a filter written for IPv4 also covers IPv6, and that separate VLANs mean separate trust zones. A forged name sends clients to an attacker's address, an unfiltered IPv6 path bypasses the firewall, and a permissive inter-VLAN route exposes management and database networks. Inventory zones and their signing state, recursive resolvers and their validation policy, IPv4 and IPv6 rule sets per boundary, router advertisement and DHCP sources, and inter-segment routes.

## Architecture and review signals

- A recursive resolver that does not validate, or applications that trust the AD bit received from a resolver over an unprotected path.
- Signed zones with RRSIG records close to expiry, a DS record at the parent that matches no current DNSKEY, or a key rollover with no monitoring. Each ends in SERVFAIL for validating clients.
- Zone transfers (AXFR) allowed to any address, open recursion on an internet-facing server, or internal names published in the public zone.
- CNAME records that point at deprovisioned cloud resources.
- Firewall or security group rules defined only for IPv4 on dual-stack hosts, and services bound to `::` that were meant to be internal.
- Access switches without RA-Guard or DHCP snooping, so any host can announce itself as the IPv6 router or DNS server.
- Inter-VLAN routing with an allow-any rule, or management interfaces reachable from user segments.

## Defensive pattern

Sign authoritative zones, automate signature refresh and key rollover, publish DS through the registrar, and alert on signature lifetime. Validate on the recursive resolver, keep host clocks synchronized, and protect the stub-to-resolver hop (loopback resolver, or DNS over TLS). DNSSEC authenticates DNS data only; the service still needs TLS. Restrict zone transfers to named secondaries with TSIG and separate internal from external views.

Write every filtering rule for both address families; if IPv6 is not used, disable it rather than leaving it unfiltered. Enable RA-Guard and DHCPv6 protections on access ports. Treat a VLAN as a broadcast boundary, not a policy: enforce default deny between segments at the routing point, allow named flows only, and place management and database listeners on segments reachable from a jump host. At the routing edge, publish route origin authorizations and apply origin validation to received BGP prefixes.

## Verification

In an owned zone, run `dig +dnssec <name>` against the validating resolver and expect the `ad` flag and RRSIG records; run `delv <name>` and expect `fully validated`. Publish a test name with a deliberately expired signature and confirm the resolver returns SERVFAIL while `dig +cd` still returns data. Attempt `dig AXFR <zone> @<server>` from a non-secondary address and expect refusal. Scan a dual-stack test host over both families and compare open ports. From a workload segment, try a management port in another segment and expect a logged drop. On a lab switch, send a router advertisement from an access port and confirm it is discarded.

## Primary references

- [RFC 9364, DNS Security Extensions (DNSSEC)](https://www.rfc-editor.org/rfc/rfc9364.html)
- [RFC 4033, DNS Security Introduction and Requirements](https://www.rfc-editor.org/rfc/rfc4033.html)
- [RFC 4035, Protocol Modifications for the DNS Security Extensions](https://www.rfc-editor.org/rfc/rfc4035.html)
- [RFC 6105, IPv6 Router Advertisement Guard](https://www.rfc-editor.org/rfc/rfc6105.html)
- [RFC 6811, BGP Prefix Origin Validation](https://www.rfc-editor.org/rfc/rfc6811.html)
- [NIST SP 800-81-2, Secure Domain Name System (DNS) Deployment Guide](https://csrc.nist.gov/pubs/sp/800/81/2/final)
- [NIST SP 800-207, Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
