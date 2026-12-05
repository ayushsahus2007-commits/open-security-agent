---
id: "foundations-applied-cryptography"
title: "cryptographic constructions, domains and state management"
domain: "foundations"
subdomain: "applied-cryptography"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc5116.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.662442+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cryptography-crypto-state"]
cwe_ids: ["CWE-327"]
attack_ids: []
language: "en"
sha256: "87b68e92656e49069786fde5aab46d7f2e30958ca1d44127d487a5d2cc57e5ee"
---
# cryptographic constructions, domains and state management

## Model and invariant

AEAD links message authenticity to authenticated context. Domain separation distinguishes purposes and prevents reuse between protocols. Entropy, nonce uniqueness and key access have independent requirements.

## Border of trust and interpretation

A test with reference cipher validates compatibility in known vectors. Nonce property under concurrency and restoration depends on application and topology. Register algorithm, version and allocator.

## Validation with synthetic evidence

Give fixtures with AAD change, previous read key and counters after restore. Evaluate return of plaintext, controlled rejection and compatibility status without real keys. Register entries, environment version, expected results, observed and sample limitations.

## References

- [Primary source](https://www.rfc-editor.org/rfc/rfc5116.html)
- [Application to safety](../cryptography/crypto-state.md)
