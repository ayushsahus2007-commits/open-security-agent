---
id: "foundations-applied-cryptography"
domain: "foundations"
title: "Cryptographic constructions, domains and state management"
source_url: "https://csrc.nist.gov/pubs/sp/800/38/d/final"
source_version: "NIST SP 800-38D / RFC 5116 / RFC 5869 / OWASP ASVS 5.0 V11"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-327", "CWE-323", "CWE-347", "CWE-208"]
owasp_ids: ["A04:2025"]
asvs_chapters: ["V11"]
attack_ids: []
related_ids: ["cryptography-aead-kdf", "cryptography-algorithm-selection-password-hashing", "cryptography-key-management-kms-hsm", "cryptography-post-quantum-migration"]
---
# Cryptographic constructions, domains and state management

## Control objective

Most cryptographic findings in reviewed code are sound primitives composed wrongly: encryption without integrity, a repeated IV, one key serving two purposes, a signature checked over the wrong bytes, or a tag comparison that leaks timing. Plaintext is recovered or a token is forged and nothing is logged. Inventory every call into a crypto library, every key with its single purpose, every stored counter or IV, and every hand-built construction. This note covers composition and state. Algorithm choice, password hashing, key custody, TLS and the post-quantum migration have dedicated cryptography notes; this one finds misuse.

## Architecture and review signals

- Unauthenticated modes: `AES/ECB`, `AES/CBC/PKCS5Padding` or `AES-CTR` with no MAC, or MAC-then-encrypt code whose padding errors are distinguishable from MAC errors.
- IV handling for AES-GCM or ChaCha20-Poly1305: a constant, a timestamp, a counter that restarts with the process or is shared by replicas, or random 96-bit IVs with no cap on messages per key. NIST SP 800-38D limits a key to 2^32 invocations when IVs are random.
- One secret used across domains: encryption and HMAC, two tenants, or session cookies and password-reset tokens, with no KDF `info` label separating them.
- Verification mistakes: `==` or `memcmp` on tags, the algorithm taken from the message (a JWT `alg` header), a verify call whose return value is ignored, or verification over bytes that are re-serialised before use.
- Empty associated data where a ciphertext should be bound to a record ID, tenant, version or direction, so ciphertexts can be moved between rows.
- Home-made constructions: `hash(secret || message)` as a MAC, truncated tags, `Math.random()` or `rand()` for keys.
- State that must never roll back (counters, ratchets, stateful signature indexes) restored from a snapshot or a cloned VM.

## Defensive pattern

Call the highest-level interface available: authenticated encryption from libsodium, Tink or the platform library, not a cipher mode plus a separate MAC. Derive one key per purpose with HKDF (RFC 5869) and a distinct `info` string, and pass the record context as associated data. When message counts are high, use a 192-bit random IV construction such as XChaCha20-Poly1305 or a counter that is persisted before it is used. Compare tags with `hmac.compare_digest`, `crypto.timingSafeEqual` or `CRYPTO_memcmp`.

Fix algorithms and key identifiers in configuration; never accept them from the message being verified. Treat counters as durable state: write ahead, and rotate the key after any restore from backup.

## Verification

In a test build, flip one bit in the ciphertext, the tag and the associated data and expect decryption to fail. Decrypt record A's ciphertext under record B's context and expect failure. Restart the service and assert the IV counter does not repeat. Run the Wycheproof test vectors against the wrapper. Search the code for `ECB`, `MD5`, `SHA1`, `Math.random` and for `==` next to `signature`, `hmac` or `tag`.

## Primary references

- [NIST SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 5116: An Interface and Algorithms for Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116.html)
- [RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869.html)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [Project Wycheproof test vectors](https://github.com/C2SP/wycheproof)
