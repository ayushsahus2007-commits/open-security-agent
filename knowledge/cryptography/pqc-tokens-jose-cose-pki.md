---
id: "cryptography-pqc-tokens-jose-cose-pki"
domain: "cryptography"
title: "Post-quantum tokens, JOSE/COSE sizing, composite PKI and KMS envelopes"
source_url: "https://datatracker.ietf.org/wg/lamps/documents/"
source_version: "IETF LAMPS Composite Signatures / COSE & JOSE PQC drafts / NIST IR 8547 (2026)"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-327", "CWE-326", "CWE-400", "CWE-295"]
owasp_ids: ["A04:2025", "A07:2025"]
asvs_chapters: ["V11", "V12", "V3"]
attack_ids: ["T1600", "T1550"]
related_ids: ["cryptography-post-quantum-migration", "cryptography-pqc-rollout", "cryptography-pki-rotation", "cryptography-key-management-kms-hsm"]
---
# Post-quantum tokens, JOSE/COSE sizing, composite PKI and KMS envelopes

## Control objective

Post-quantum keys and signatures are an order of magnitude larger than Ed25519 or ECDSA P-256. Naive drop-in replacement breaks HTTP header limits (431 Request Header Fields Too Large), cookie size caps (4 KiB), TLS certificate chain fragmentation, and database column widths, which pushes teams to disable verification or roll back to classical algorithms. Designing tokens, PKI chains, and KMS envelope wrapping for PQC sizes early prevents operational outages while maintaining hybrid and composite cryptographic assurance through the 2030/2035 NIST IR 8547 transition.

## Architecture and review signals

- Bearer JWTs carried in `Authorization` headers or browser cookies switched to ML-DSA-65 (3,309-byte signature, ~4.5 KiB base64url overhead) or ML-DSA-87 (4,627-byte signature) without moving to opaque reference tokens or raising reverse-proxy header buffers.
- Multi-tier X.509 certificate chains (root + two intermediates + leaf) signed with ML-DSA or SLH-DSA, inflating TLS ServerHello/Certificate flights beyond 12–20 KiB and triggering middlebox drops or initial congestion-window stalls.
- Ad-hoc dual signatures concatenated in application code without a domain-separated combiner, allowing signature-stripping or algorithm-substitution downgrades when a verifier accepts either signature independently.
- KMS envelope encryption that wraps data-encryption keys (DEKs) solely with classical RSA-OAEP for archives whose retention exceeds 2030, leaving ciphertext exposed to harvest-now-decrypt-later if wrapped DEKs are exfiltrated.
- Fixed-width database columns (`VARCHAR(512)`), protobuf max-message limits, or OCSP/CRL caches sized only for 64–256-byte classical signatures.

## Defensive pattern

Keep browser and API session tokens opaque (random 256-bit handle referencing server-side state) or terminate ML-DSA-signed JWTs/COSE tokens on internal service-to-service paths with explicitly tested header and payload budgets. When transitional dual-algorithm certificates or signatures are required, use standardized IETF LAMPS composite signature OIDs with strict domain separation and mandatory verification of both components rather than bespoke concatenation. Compress TLS certificate chains via RFC 8879 certificate compression, keep intermediates shallow, and suppress root certificates from wire transmission. For data at rest, rotate KMS key-encryption keys (KEKs) to AES-256-GCM or hybrid ML-KEM key-wrapping envelopes and store an explicit algorithm-version header per ciphertext so old records decrypt cleanly during multi-year rollouts.

## Verification

Run `python3 -m open_security_agent x509-evidence <bundle.pem> --scope <dir>` to inspect certificate OIDs, classical key sizes, and validity dates past NIST IR 8547 deprecation (2030) and disallowance (2035) boundaries. Run `python3 -m open_security_agent pqc-plan <repo> --handshake <handshake.json> --x509 <x509.json>` to generate a five-wave migration plan covering inventory, hybrid TLS/SSH, PKI/token sizing, KMS envelopes, and classical deprecation. Load-test reverse proxies, WAFs, CDNs, and API gateways with realistic ML-DSA-65/87 certificate chains and COSE/JOSE payloads to confirm zero HTTP 431 or TLS fragmentation failures.

## Primary references

- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [IETF LAMPS Working Group: Composite ML-DSA for Use in X.509 Public Key Infrastructure](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)
- [IETF COSE: ML-DSA for JOSE and COSE](https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/)
- [RFC 8879, TLS Certificate Compression](https://www.rfc-editor.org/rfc/rfc8879)
- [MITRE CWE-327](https://cwe.mitre.org/data/definitions/327.html)
- [MITRE CWE-400](https://cwe.mitre.org/data/definitions/400.html)
