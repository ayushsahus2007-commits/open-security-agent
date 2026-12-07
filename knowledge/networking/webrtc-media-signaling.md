---
id: "networking-webrtc-media-signaling"
domain: "networking"
title: "WebRTC security: signaling authentication, DTLS-SRTP, TURN relays and ICE privacy"
source_url: "https://www.rfc-editor.org/rfc/rfc8827.html"
source_version: "RFC 8827 / RFC 8656 / OWASP ASVS 5.0 V17"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-287", "CWE-319", "CWE-918", "CWE-200"]
owasp_ids: ["A01:2025", "A02:2025", "A04:2025"]
asvs_chapters: ["V12", "V17"]
attack_ids: ["T1040", "T1190"]
related_ids: ["networking-tls-quic", "apis-graphql-grpc-websockets", "web-ssrf", "cryptography-post-quantum-migration"]
---
# WebRTC security: signaling authentication, DTLS-SRTP, TURN relays and ICE privacy

## Control objective

WebRTC separates signaling (carried over HTTPS/WebSockets) from peer-to-peer or SFU/MCU media and data channels (carried over ICE, STUN, TURN, DTLS-SRTP, and SCTP). Vulnerabilities arise when signaling omits room/peer authorization, SDP `a=fingerprint` attributes are tampered with in transit, TURN relays act as open proxies into internal RFC 1918/cloud-metadata networks, or ICE candidates leak private client IP addresses.

## Architecture and review signals

- Signaling WebSocket or REST endpoints that accept SDP offers/answers and ICE candidates without authenticating the caller, validating browser `Origin`, or checking room/call membership.
- Custom native or SFU WebRTC stacks enabling unencrypted RTP (`SDES` or cleartext RTP) instead of mandatory DTLS-SRTP, or failing to bind the peer certificate's `a=fingerprint` hash over an integrity-protected signaling channel.
- Self-hosted TURN servers (`coturn` or custom relays) using static long-term shared secrets embedded in client bundles, or lacking peer-address deny-lists (`no-loopback-peers`, `no-multicast-peers`, RFC 1918, `169.254.169.254` cloud metadata, and internal cluster CIDRs), turning the TURN server into an arbitrary UDP/TCP SSRF relay.
- Unbounded `RTCDataChannel` message handlers parsing untrusted peer payloads without size caps or schema validation, or media servers lacking per-session bandwidth and participant limits.
- Client configurations exposing host/srflx local interface IPs to untrusted peers when relay-only (`iceTransportPolicy: "relay"`) or mDNS candidate obfuscation is required for user privacy.
- Long-lived recorded media streams negotiated with classical-only DTLS 1.2 ECDHE where post-quantum DTLS 1.3 hybrid key exchange (`X25519MLKEM768`) is required by data-retention policy.

## Defensive pattern

Authenticate and authorize every signaling message over TLS/WSS with exact `Origin` checks and server-bound room membership, treating SDP and ICE payloads as untrusted input. Enforce DTLS-SRTP (preferring DTLS 1.3 with AEAD ciphers and hybrid PQC groups as stacks mature) and reject any downgrade to cleartext RTP or SDES. Issue short-lived, time-bounded HMAC TURN REST credentials (`ephemeral username = expiry:user_id`) per session, and configure TURN servers to explicitly deny loopback, link-local (`169.254.0.0/16`), multicast, and internal private CIDRs on relay peer addresses, placing TURN relays in an isolated DMZ subnet. Enforce strict message-size and schema checks on `RTCDataChannel` receivers, and support `iceTransportPolicy: "relay"` for privacy-sensitive calls.

## Verification

Write integration tests verifying that an unauthenticated or non-member caller cannot inject SDP/ICE messages into an active signaling room, that expired or tampered TURN HMAC credentials fail allocation, and that TURN `CreatePermission` / `Connect` requests targeting `127.0.0.1`, `169.254.169.254`, and RFC 1918 ranges are rejected by the relay configuration. Inspect SFU/client configuration to confirm DTLS-SRTP is mandatory and cleartext RTP is disabled.

## Primary references

- [RFC 8827, WebRTC Security Architecture](https://www.rfc-editor.org/rfc/rfc8827.html)
- [RFC 8656, Traversal Using Relays around NAT (TURN)](https://www.rfc-editor.org/rfc/rfc8656.html)
- [OWASP ASVS 5.0 V17 WebRTC](https://owasp.org/www-project-application-security-verification-standard/)
- [MITRE CWE-918](https://cwe.mitre.org/data/definitions/918.html)
