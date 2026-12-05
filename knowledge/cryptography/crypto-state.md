---
id: "cryptography-crypto-state"
title: "State contracts for AEAD and key rotation"
domain: "cryptography"
subdomain: "crypto-state"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.341891+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cryptography-aead-kdf"]
cwe_ids: ["CWE-323"]
attack_ids: []
language: "en"
sha256: "2e209bbbd09296c5a78a9dda0262189018f74529b443854c5b8584955cf3c020"
---
# State contracts for AEAD and key rotation

## Technical overview and architecture

Set an envelope versioned with type, key identifier, version, nonce and authenticated ciphertext. The published format defines serialization, and validation should avoid multiple interpretations. AAD links context, for example registration class, envelope version, and tenant when these values define who can read. The authorization layer chooses the tenant. AAD preserves the cryptographic link at the time of reading.

## Prerequisites

Learn algorithm, library, key provider, key message budget, competition, backup strategy, and historical data reading time. Register which key combination and version is enabled to write and which ones you can still read.

## Invariants and boundaries

- `key_id` points to a previously authorized key. The format does not grant authority to download new keys.
- For algorithms that require unique nonces, the property is by key. Counter persistence, restoration and multiple writers are part of the contract.
- Readings identify version and key ID before authenticating. Plaintext is only released after authentication success.
- Rotation reduces writing scope, preserves planned reading and allows documented deactivation. Key usage log avoids capturing plaintext or secret material.

## Failure classes and false positives

A restore can reintroduce old allocator status, although the key has remained current. Another invalid tag cause is differences in AAD or canonized bytes between versions. Incorrectly selected key and file truncation can produce the same signal. The absence of failures in a normal window shows no behavior during recovery.

## Safe assessment

Draw up a scenario table with synthetic keys. For each, register software, format version, writer, `key_id` and transition, no secret material.

| Situation | Observable property |
|---|---|
| Reading in the current version | Identity and authenticity verified before return |
| Ciphertext or modified synthetic AAD | Controlled error and no plaintext |
| Competing writing | Allocation maintains the property required by the algorithm |
| Restort or restor | Allocator follows the new state or key changes plan |
| Old envelope in new release | Reading follows expected compatibility matrix |

## Mitigation and retest

Use libraries and mature key management. Choose construction as per the nonce property that the system can secure. Disable old writing, migrate data, and revoke reading only after validating retention, contingency, and recovery. Acceptance criteria include version traceability, generic negative validation, and possibility of rollback that does not reintroduce state reuse.

## Limitations

Results of standardized vectors cover algorithm interoperability, and production properties depend on the source of randomness, topology and restoration. Keep the justification of quantitative limits according to construction and parameters.

## Primary references

- [RFC 5116](https://www.rfc-editor.org/rfc/rfc5116.html)
- [NIST SP 800-57](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [AEAD and KDF](aead-kdf.md)
