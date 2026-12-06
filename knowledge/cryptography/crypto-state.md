---
id: "cryptography-crypto-state"
domain: "cryptography"
title: "State contracts for AEAD and key rotation"
source_url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
source_version: "NIST SP 800-57 Part 1 Rev. 5 / NIST SP 800-38D / IRTF CFRG AEAD usage limits draft / ASVS 5.0 V11"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-323", "CWE-324"]
owasp_ids: ["A04:2025", "A06:2025"]
asvs_chapters: ["V11", "V13"]
attack_ids: []
related_ids: ["cryptography-aead-kdf", "cryptography-key-management-kms-hsm", "cryptography-crypto-agility-inventory", "foundations-distributed-systems"]
---
# State contracts for AEAD and key rotation

## Control objective

Correct algorithms still fail when the state around them is lost or duplicated. A nonce counter kept in memory resets after a crash. A virtual machine restored from a snapshot, or a container cloned from an image, repeats the counters and random generator state it had at capture. Two replicas encrypt under one key with independent counters. A key is rotated and old data can no longer be read, or old versions are never retired. Inventory, for every key, its writers, where its nonce or usage counter lives, how ciphertext records the key version, and what rotation does to existing data.

## Architecture and review signals

- A counter nonce held only in process memory, or persisted after use instead of before, so a crash reissues the last values.
- Snapshots, clones, forks and backup restores of a host that holds counter state or a user-space random generator seeded before capture.
- Several instances, threads or regions sharing one data key with no partition of the nonce space, such as a per-writer prefix.
- Ciphertext stored with no key ID or version, so decryption tries keys in turn or assumes the current one.
- Rotation that replaces the key in place, so old ciphertext becomes unreadable or an application rollback meets an unknown key.
- No count of messages or bytes per key and no trigger to rotate before the algorithm's limit.
- Retired key versions that stay enabled for encryption, or are deleted while backups, replicas, queues or caches still hold data under them.

## Defensive pattern

Write the contract down per key: single or multiple writers, nonce scheme, message limit, cryptoperiod and retirement steps (NIST SP 800-57 Part 1). For counter nonces, reserve a block of values durably before using it and skip the remainder after a restart. For multiple writers, give each a unique fixed field in the nonce, or use a fresh data key per object under envelope encryption so that no counter is shared. Where restore or clone is possible, prefer random 192-bit nonces or per-object keys.

Store a key ID and format version with every ciphertext and bind them as associated data. Rotation is a sequence, not an event: add the new version for decryption everywhere, switch encryption to it, re-encrypt or let old data age out, disable the old version for encryption, then delete it only after backups and replicas no longer need it. Cloud KMS automatic rotation typically keeps earlier key material so existing ciphertext still decrypts, and does not re-encrypt stored data.

## Verification

In a test environment, stop the encrypting process abruptly during a write burst, restart it, and assert that no (key ID, nonce) pair repeats across the two runs. Rotate a key, then read a record written before rotation and one written after. Restore a backup older than the rotation and decrypt it. Check that messages per key version are counted.

## Primary references

- [NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [NIST SP 800-38D, Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [IRTF CFRG, Usage Limits on AEAD Algorithms](https://datatracker.ietf.org/doc/draft-irtf-cfrg-aead-limits/)
- [AWS KMS, Rotate AWS KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)
- [Google Cloud KMS, Key rotation](https://cloud.google.com/kms/docs/key-rotation)
- [MITRE CWE-323](https://cwe.mitre.org/data/definitions/323.html)
