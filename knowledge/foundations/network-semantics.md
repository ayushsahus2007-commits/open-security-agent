---
id: "foundations-network-semantics"
domain: "foundations"
title: "Networks, control planes and transport invariants"
source_url: "https://csrc.nist.gov/pubs/sp/800/207/final"
source_version: "NIST SP 800-207 / RFC 2827 (BCP 38) / RFC 7239 / RFC 6811 / RFC 6105"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-290", "CWE-291", "CWE-348", "CWE-350"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V12", "V13"]
attack_ids: ["T1557", "T1557.002", "T1498.002"]
related_ids: ["networking-dns-segmentation", "networking-tls-quic", "web-ssrf", "containers-network-rbac"]
---
# Networks, control planes and transport invariants

## Control objective

Network location and addresses are claims, not credentials. A source IP can be forged on connectionless transports. Routes and names are decided by control planes (BGP, DNS, ARP, IPv6 neighbour discovery, DHCP, service discovery) that were designed without authentication. The cost is authentication bypass through a forged client address, interception through a route or neighbour hijack, reflected denial of service, and free lateral movement inside a "trusted" network. Inventory every decision keyed on IP, hostname, port, VLAN or header, every hop that terminates and re-originates connections, and who can speak each control-plane protocol.

## Architecture and review signals

- Address allow-lists as the only control: `if ip in internal_ranges`, `allow 10.0.0.0/8;`, admin endpoints or metadata services protected by source range alone.
- Client address read from `X-Forwarded-For`, `Forwarded` or `X-Real-IP` by taking the leftmost value, or accepted from any peer instead of only from known proxies; rate limits and audit logs keyed on that value.
- UDP services that answer with more bytes than they receive and do not validate the source (open DNS resolvers, NTP, memcached, SSDP), and no BCP 38 source filtering at the edge.
- Layer 2 trust: flat VLANs without DHCP snooping, dynamic ARP inspection or IPv6 RA Guard; IPv6 enabled by default and unfiltered while IPv4 is firewalled.
- Authorization by reverse DNS or hostname; internal names that an outsider can register or answer for.
- BGP prefixes announced without ROAs, and peers accepted without route origin validation.
- Plaintext or unauthenticated internal protocols justified by "it is inside the VPC"; service mesh mutual TLS left in permissive mode.

## Defensive pattern

Authenticate the peer cryptographically at each hop with mutual TLS or signed tokens, and treat network position as an extra signal at most. NIST SP 800-207 states the principle: no implicit trust is granted on the basis of network location. Configure the exact list of trusted proxies, take the client address by counting hops from the right of `X-Forwarded-For`, and strip client-supplied copies of these headers at the edge.

Filter spoofed sources on ingress and egress as BCP 38 describes. Disable or rate-limit amplifying UDP services. Publish ROAs for owned prefixes and reject RPKI-invalid routes. Apply the same filtering to IPv6 as to IPv4. Keep default-deny segmentation to limit blast radius, not as a substitute for authentication.

## Verification

Send a test request with a forged `X-Forwarded-For: 127.0.0.1`, once directly to the application and once through the proxy; the logged client address and every address-based rule must ignore the forged value. Scan owned ranges over both address families (`nmap` and `nmap -6`) and compare the exposed ports. From a lab segment, emit a packet with a source outside the segment's prefix and confirm the edge drops it. Attempt a plaintext connection between two mesh workloads and expect it to be reset.

## Primary references

- [NIST SP 800-207: Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [RFC 2827 (BCP 38): Network Ingress Filtering](https://www.rfc-editor.org/rfc/rfc2827.html)
- [RFC 7239: Forwarded HTTP Extension](https://www.rfc-editor.org/rfc/rfc7239.html)
- [RFC 6811: BGP Prefix Origin Validation](https://www.rfc-editor.org/rfc/rfc6811.html)
- [RFC 6105: IPv6 Router Advertisement Guard](https://www.rfc-editor.org/rfc/rfc6105.html)
- [CWE-291: Reliance on IP Address for Authentication](https://cwe.mitre.org/data/definitions/291.html)
