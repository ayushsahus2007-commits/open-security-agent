---
id: "cryptography-pqc-side-channels-implementation"
domain: "cryptography"
title: "Post-quantum implementation pitfalls: side channels, fault injection and stateful signing"
source_url: "https://csrc.nist.gov/pubs/fips/203/final"
source_version: "FIPS 203, FIPS 204, FIPS 205 (2024) / NIST SP 800-208 (2020) / KyberSlash (2023)"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-208", "CWE-327", "CWE-330", "CWE-323"]
owasp_ids: ["A04:2025"]
asvs_chapters: ["V11"]
attack_ids: ["T1600"]
related_ids: ["cryptography-post-quantum-migration", "cryptography-pqc-rollout", "cryptography-crypto-state", "foundations-side-channels"]
---
# Post-quantum implementation pitfalls: side channels, fault injection and stateful signing

## Control objective

Switching from RSA or ECDH to FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) removes Shor's algorithm from the threat model, but lattice and hash-based primitives introduce new implementation failures. Variable-time modular division during ML-KEM decapsulation (KyberSlash1 and KyberSlash2), secret-dependent rejection sampling or NTT table lookups in ML-DSA, unhedged deterministic signing under fault injection, and one-time state reuse in LMS/XMSS can recover secret keys without a quantum computer. Review PQC deployments for implementation maturity, constant-time guarantees, and hardware-backed state enforcement rather than treating algorithm names as sufficient.

## Architecture and review signals

- Custom, vendored, or pre-standard `Kyber` / `Dilithium` C or Rust implementations shipped directly in application code instead of audited FIPS 203/204 providers (OpenSSL 3.5+, Go 1.24+ `crypto/mlkem`, JDK 24+, BoringSSL/AWS-LC).
- Compiler optimizations or CPU division instructions (`div` / `udiv`) on secret-dependent operands inside ML-KEM `Poly_Compress` or `Decrypt` routines (the KyberSlash class of timing leaks).
- ML-DSA signing configured in pure deterministic mode on devices exposed to physical or glitch fault injection without hedged randomness (`rnd` fresh from a CSPRNG per FIPS 204 Section 5.2).
- Stateful hash-based signatures (LMS / HSS / XMSS per NIST SP 800-208) whose leaf index counter is stored on a mutable filesystem, cloned VM snapshot, or replicated container rather than a monotonic hardware counter inside an HSM.
- Prototyping libraries such as `liboqs` compiled into production network daemons or TLS terminators despite upstream warnings that `liboqs` is not hardened against physical side-channel attacks.
- Implicit-rejection failures in ML-KEM decapsulation where error branches, timing, or alert messages distinguish malformed ciphertexts from valid ones, reintroducing chosen-ciphertext oracles.

## Defensive pattern

Consume ML-KEM, ML-DSA and SLH-DSA from maintained, constant-time standard libraries or FIPS-validated modules, and keep `liboqs` restricted to interoperability labs and test harnesses. Enforce hedged ML-DSA signing by default so a single fault or nonce bias does not leak the signing key, and verify that ML-KEM decapsulation executes constant-time implicit rejection on invalid ciphertexts. Never deploy stateful hash-based signatures (LMS/XMSS) in stateless cloud workloads, containers, or VM images; restrict them to firmware and boot-signing HSMs with hardware-enforced non-volatile state and zero backup-restore rollback of the leaf counter. Pair library upgrades with `open_security_agent crypto-inventory` and `pqc-plan` so pre-standard symbols and prototyping dependencies are flagged before release.

## Verification

Run `python3 -m open_security_agent crypto-inventory <repo>` and `python3 -m open_security_agent pqc-plan <repo>` to detect pre-standard `kyber`/`dilithium` identifiers, `liboqs` production links, and unhedged or custom lattice code. Confirm library versions meet or exceed audited FIPS 203/204 baselines (OpenSSL >= 3.5, Go >= 1.24, JDK >= 24) and verify constant-time build flags in CI. For hardware or embedded targets, require dudect or TVLA timing-leakage tests across decapsulation and signing paths, and audit HSM policy to prove stateful LMS/XMSS keys cannot be exported or cloned.

## Primary references

- [FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204, Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205, Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST SP 800-208, Recommendation for Stateful Hash-Based Signature Schemes](https://csrc.nist.gov/pubs/sp/800-208/final)
- [KyberSlash: Exploiting secret-dependent division timings in Kyber implementations](https://kyberslash.cr.yp.to/)
- [Open Quantum Safe liboqs security guidance](https://github.com/open-quantum-safe/liboqs/blob/main/SECURITY.md)
- [MITRE CWE-208: Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)
