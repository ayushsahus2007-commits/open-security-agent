---
id: "cryptography-aead-kdf"
title: "AEAD, nonces, KDF and message integrity"
domain: "cryptography"
subdomain: "aead-kdf"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc5116.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cryptography-pki-rotation"]
cwe_ids: ["CWE-323", "CWE-916"]
attack_ids: []
language: "en"
sha256: "ccbcf18bb47ac9ef29a279b13d0b6b0958ddcb003615446f0677adaac56f847a"
---
# AEAD, nonces, KDF and message integrity

## Technical overview and architecture

AEAD authentica ciphertext and AAD. Unsecreted hash provides distinct MAC property and signature. HKDF separates extraction and expansion. Password KDF requires compatible cost.

## Prerequisites

Identify algorithm, envelope, serialization, origin of entropy, nonce allocator, AAD, KDF and volume limits.

## Invariants and trust boundaries

Nonce uniqueness per key when required must survive restoration and competition. AAD connects version and context of the message. Check authentication before making plaintext available.

## Failure classes, evidence, and false positives

Retries, snapshots and counters restarted can repeat nonce. Miscellaneous serialization interoperability breakdown. Tag error can indicate key, AAD or corruption.

## Authorized assessment and evidence interpretation

Validate integrity with reference vectors and rest and rotation independent fixtures. Test modification rejection and typed internal error without exposing content.

## Mitigation, contextual impact, and retesting

Use revised primitives and versioned formats, separate keys by purpose and account for volume. Retest competition, failure and recovery. Evaluate the impact by asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

Nonce policy varies by algorithm. Hashes and keys have life cycles of their own. See RFC 5869 for HKDF.

## Primary references

- [Primary reference](https://www.rfc-editor.org/rfc/rfc5116.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc5869.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc5280.html)

## Related article

- [PKI, signature and key lifecycle](pki-rotation.md)
