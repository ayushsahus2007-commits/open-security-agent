---
id: "cryptography-crypto-agility-inventory"
domain: "cryptography"
title: "Cryptographic inventory (CBOM) and crypto-agility"
source_url: "https://cyclonedx.org/capabilities/cbom/"
source_version: "CycloneDX 1.7 CBOM / NIST CSWP 39 / ASVS 5.0 V11"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-327", "CWE-757", "CWE-1240"]
owasp_ids: ["A04:2025"]
asvs_chapters: ["V11"]
attack_ids: []
related_ids: ["cryptography-post-quantum-migration", "cryptography-algorithm-selection-password-hashing", "cryptography-pki-rotation", "supply-chain-provenance-sbom"]
---
# Cryptographic inventory (CBOM) and crypto-agility

## Control objective

A team cannot migrate cryptography it has not found. Build an inventory of every algorithm, key, certificate and protocol in use, with its owner and the data it protects, and design each use so the algorithm can change without rewriting the system. This is the first step of every post-quantum plan and it also finds classical weaknesses such as MD5, SHA-1, RC4, 3DES and short RSA keys.

## Architecture and review signals

- No single list of where asymmetric cryptography is used: TLS termination, service mesh, SSH, VPN, token signing (JWT, SAML), code and artifact signing, database and backup encryption, key wrapping in a KMS, device identity.
- Stored ciphertexts, tokens or signatures with no algorithm or key identifier, so old and new formats cannot coexist during a rotation.
- Algorithm choice compiled into code (`RSA.generate(2048)`, `SHA1`, `secp256r1`, `ES256`) or fixed-width fields sized for one algorithm.
- A negotiation path where the peer or the token header selects the algorithm, with no allowlist. This is how downgrade and `alg` confusion happen.
- Cryptography inside dependencies, appliances and managed services that the team does not control and has no vendor roadmap for.

## Defensive pattern

Record the inventory as a Cryptography Bill of Materials. CycloneDX describes algorithms, keys, certificates and protocols as `cryptographic-asset` components next to the software inventory, so it can be generated in CI and compared between releases. For each asset record the primitive, parameter set, where it is configured, the confidentiality lifetime of the protected data and whether a quantum computer breaks it. Rank by exposure: internet-facing key exchange for long-lived secrets first, long-lived signing roots next. Make each use agile: put a version or algorithm identifier in every envelope, select algorithms from server-side configuration against an allowlist, wrap data keys so that changing the wrapping algorithm does not require re-encrypting the data, and keep a tested path to read old formats. Treat a pattern match in source as a candidate only. A string such as `rsa` in a comment or a test vector is not a use.

## Verification

List candidates for one file or a whole scoped directory with `python3 -m open_security_agent crypto-inventory --scope <dir>` (add `--format cbom` to export CycloneDX 1.7 CBOM JSON, or import an external CBOM with `cbom-triage`) and confirm each candidate against the call site before recording it. Compare two release inventories with `python3 -m open_security_agent compare-crypto-inventory <before.json> <after.json> --scope <dir>` and require a review whenever a quantum-vulnerable, classically weak, or pre-standard asset is introduced. Run an algorithm-swap test: change the configured algorithm in a staging build, confirm new data uses it, old data still decrypts and verifies, and a peer that requests a removed algorithm is refused.

## Primary references

- [CycloneDX Cryptography Bill of Materials](https://cyclonedx.org/capabilities/cbom/)
- [NIST CSWP 39, Considerations for Achieving Crypto Agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)
- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [OWASP ASVS 5.0](https://asvs.owasp.org/)
- [MITRE CWE-757](https://cwe.mitre.org/data/definitions/757.html)
