---
id: "cryptography-aead-kdf"
domain: "cryptography"
title: "AEAD, nonces, KDF and message integrity"
source_url: "https://csrc.nist.gov/pubs/sp/800/38/d/final"
source_version: "NIST SP 800-38D / RFC 5116 / RFC 8439 / RFC 8452 / RFC 5869 / ASVS 5.0 V11"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-323", "CWE-1204", "CWE-327"]
owasp_ids: ["A04:2025"]
asvs_chapters: ["V11"]
attack_ids: []
related_ids: ["cryptography-crypto-state", "cryptography-algorithm-selection-password-hashing", "foundations-applied-cryptography", "cryptography-key-management-kms-hsm"]
---
# AEAD, nonces, KDF and message integrity

## Control objective

Authenticated encryption with associated data (AEAD) gives confidentiality and integrity in one operation, but only while each (key, nonce) pair is used once. Repeating a nonce under AES-GCM or ChaCha20-Poly1305 exposes the XOR of the two plaintexts and lets an attacker recover the authentication key and forge messages. Other frequent failures are unauthenticated encryption (CBC or CTR alone), ciphertext not bound to its context, and one key used for several purposes. Inventory every place that encrypts or authenticates application data: algorithm, nonce source, associated data, key derivation, and messages per key.

## Architecture and review signals

- AES-GCM with a nonce from a random generator and no bound on messages per key. NIST SP 800-38D limits a key to 2^32 encryptions when nonces are random.
- A fixed, zero or reused nonce, a counter that restarts at zero after a process restart, or a nonce derived from a timestamp or record ID that can repeat.
- Non-AEAD modes: `AES/CBC/PKCS5Padding`, `AES/ECB`, CTR without a MAC, or a hand-built encrypt-and-MAC with a comparison that is not constant-time.
- Empty associated data: record ID, tenant, format version and key ID are not bound, so ciphertexts can be swapped between rows or users.
- Plaintext released before the tag is verified (streaming decryption), or tags truncated below 128 bits.
- HKDF misuse: the same output key for encryption and MAC, an empty `info`, or HKDF applied to a password. HKDF (RFC 5869) is for high-entropy input; passwords need a password hashing function.

## Defensive pattern

Use a library AEAD interface and do not assemble modes by hand. Choose AES-256-GCM where AES hardware support exists, or ChaCha20-Poly1305 (RFC 8439) otherwise, with 96-bit nonces and full 128-bit tags. With a single writer, use a counter nonce that is persisted. With many writers or random nonces, either derive a fresh key per message or per object with HKDF, or use an extended-nonce construction such as XChaCha20-Poly1305 with its 192-bit nonce, or the nonce-misuse-resistant AES-GCM-SIV (RFC 8452). Rotate keys well before the message limit. Put the format version, key ID and record context in the associated data, and store version, key ID and nonce beside the ciphertext.

Derive separate keys per purpose with HKDF: `Extract` with a salt, then `Expand` with a distinct `info` string for each use and direction. Treat any tag failure as a hard error with no partial output and no detail to the caller.

## Verification

Run the library against the Project Wycheproof vectors for the chosen algorithm. In unit tests, flip one bit in the ciphertext, the tag, the nonce and the associated data in turn and expect decryption to fail each time with the same error. Encrypt many messages in a test run, including across a restart, collect the (key ID, nonce) pairs and assert there are no duplicates.

## Primary references

- [NIST SP 800-38D, Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 5116, An Interface and Algorithms for Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116.html)
- [RFC 8439, ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html)
- [RFC 8452, AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc8452.html)
- [RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869.html)
- [IRTF CFRG, Usage Limits on AEAD Algorithms](https://datatracker.ietf.org/doc/draft-irtf-cfrg-aead-limits/)
- [Project Wycheproof](https://github.com/C2SP/wycheproof)
- [MITRE CWE-323](https://cwe.mitre.org/data/definitions/323.html)
