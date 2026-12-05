---
id: "cryptography-pki-rotation"
title: "PKI, signature and key lifecycle"
domain: "cryptography"
subdomain: "pki-rotation"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cryptography-aead-kdf"]
cwe_ids: ["CWE-295", "CWE-298"]
attack_ids: []
language: "en"
sha256: "b7ca6469834ff94ac57eb730bdf68a42d99247047b77317a73041395bdb176ce"
---
# PKI, signature and key lifecycle

## Technical overview and architecture

Trust anchors, path validation, name policy, key use, and revocation determine trust. Signature links data to an authenticated key for a purpose.

## Prerequisites

Catalog roots, intermediates, key per use, ownership, validity, storage, restor and access trail.

## Invariants and trust boundaries

The private key has limited access and track. Validation requires use, identity and expected time. Rotation must coordinate signature, verification and distribution.

## Failure classes, evidence, and false positives

Clock skew, wrong middleman, unavailable revocation and cache may appear as the same failure. Decryption key retention requires own policy.

## Authorized assessment and evidence interpretation

Set up synthetic certificates for different use, identity and validity. Register the effective validation rule and test the rotation window.

## Mitigation, contextual impact, and retesting

Define signature with separate keys, rotation with controlled overlap, quarantine due to commitment and recovery tested. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

The consumer can apply different revocation policy by platform. Use RFC 5280 for path format and validation.

## Primary references

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc5869.html)
- [Additional reference](https://www.rfc-editor.org/rfc/rfc5280.html)

## Related article

- [AEAD, nonces, KDF and message integrity](aead-kdf.md)
