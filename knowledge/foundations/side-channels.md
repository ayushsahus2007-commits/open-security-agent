---
id: "foundations-side-channels"
domain: "foundations"
title: "Side channels: timing, cache, compression and error oracles"
source_url: "https://cwe.mitre.org/data/definitions/208.html"
source_version: "CWE 5.0 (CWE-208, CWE-203, CWE-1037) / RFC 7457 / FIPS 203 / CVE-2024-37880"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-208", "CWE-203", "CWE-385", "CWE-1037", "CWE-14"]
owasp_ids: ["A04:2025"]
asvs_chapters: ["V11", "V15"]
attack_ids: []
related_ids: ["foundations-applied-cryptography", "foundations-compilers", "foundations-hardware", "cryptography-post-quantum-migration"]
---
# Side channels: timing, cache, compression and error oracles

## Control objective

A side channel leaks a secret through something the code never meant to output: how long an operation took, which cache lines it touched, how large the response was, or which error came back. Inventory every place where a secret meets attacker-controlled input: token and signature comparison, decryption and unpadding, key generation and decapsulation, login and recovery responses, and compressed responses that mix secrets with reflected input.

## Architecture and review signals

- Secrets compared with `==`, `strcmp`, `memcmp`, `String.equals` or an early-exit loop: API keys, HMAC tags, webhook signatures, CSRF tokens, reset codes.
- Branches, loop bounds, table lookups, divisions or variable-time big-integer operations that depend on secret values in cryptographic code.
- Different status codes, messages, response sizes or latencies for "unknown user" and "wrong password", or for "bad padding" and "bad MAC".
- TLS-level compression enabled (CRIME), or HTTP compression on responses that contain a secret and attacker-influenced text (BREACH).
- Secrets in a process or on a core shared with untrusted code, exposed to cache-timing and speculative execution attacks such as Spectre.
- Hand-written "constant-time" C with no check of the compiled output, and `memset` used to wipe keys, which a compiler may remove (CWE-14).
- Post-quantum code from a reference implementation without later fixes. KyberSlash was a secret-dependent division in Kyber libraries. CVE-2024-37880 was Clang turning branch-free source in `poly_frommsg` into a secret-dependent branch.

## Defensive pattern

Compare secrets with a constant-time primitive: `hmac.compare_digest` in Python, `crypto.timingSafeEqual` in Node.js (which throws when lengths differ, so compare fixed-length digests), `subtle.ConstantTimeCompare` in Go. Use vetted cryptographic libraries, AEAD modes that remove padding oracles, and one error message and one code path for every authentication failure. Disable TLS compression, and for BREACH mask or rotate per-request secrets and keep them out of compressed bodies that reflect input.

Constant-time is a property of the machine code, not the source. Optimizers may reintroduce branches, and the CPU may add data-dependent timing (CWE-1037). Rebuild and recheck for each compiler version, flag set and target architecture. Wipe keys with `explicit_bzero`, `memset_s` or the library's zeroization call. For ML-KEM and ML-DSA, use implementations with published side-channel review, keep decapsulation and its implicit rejection path constant-time.

## Verification

Use statistical leakage detection instead of a single stopwatch run: dudect feeds two input classes (fixed and random) and applies Welch's t-test to the timing distributions; a pass does not prove the code is constant-time. Mark secrets as uninitialized under Valgrind Memcheck so any branch or memory index that depends on them is reported. Disassemble the hot functions for each release build and look for conditional jumps and division instructions on secret data. For web endpoints in a test environment, collect thousands of timings per case for valid and invalid users and compare distributions, and diff response bodies, headers and lengths across failure cases.

## Primary references

- [MITRE CWE-208, Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)
- [MITRE CWE-203, Observable Discrepancy](https://cwe.mitre.org/data/definitions/203.html)
- [MITRE CWE-1037, Processor Optimization Removal or Modification of Security-critical Code](https://cwe.mitre.org/data/definitions/1037.html)
- [MITRE CWE-14, Compiler Removal of Code to Clear Buffers](https://cwe.mitre.org/data/definitions/14.html)
- [RFC 7457, Summarizing Known Attacks on TLS and DTLS](https://www.rfc-editor.org/rfc/rfc7457)
- [BREACH attack](https://www.breachattack.com/)
- [Spectre and Meltdown](https://spectreattack.com/)
- [KyberSlash](https://kyberslash.cr.yp.to/)
- [NVD CVE-2024-37880](https://nvd.nist.gov/vuln/detail/CVE-2024-37880)
- [FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [BearSSL, Constant-Time Crypto](https://www.bearssl.org/constanttime.html)
- [dudect](https://github.com/oreparaz/dudect)
- [Python hmac.compare_digest](https://docs.python.org/3/library/hmac.html)
- [Go crypto/subtle](https://pkg.go.dev/crypto/subtle)
- [Node.js crypto.timingSafeEqual](https://nodejs.org/api/crypto.html)
