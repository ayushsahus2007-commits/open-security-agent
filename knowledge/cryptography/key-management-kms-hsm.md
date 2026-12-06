---
id: "cryptography-key-management-kms-hsm"
domain: "cryptography"
title: "Key management with KMS and HSM"
source_url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
source_version: "NIST SP 800-57 Part 1 Rev. 5 / FIPS 140-3 / AWS KMS Developer Guide / ASVS 5.0 V11"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-321", "CWE-324", "CWE-732", "CWE-522"]
owasp_ids: ["A04:2025", "A02:2025"]
asvs_chapters: ["V11", "V13"]
attack_ids: ["T1552.004", "T1485"]
related_ids: ["cloud-storage-keys-and-data", "cryptography-aead-kdf", "cryptography-pki-rotation", "cryptography-post-quantum-migration"]
---
# Key management with KMS and HSM

## Control objective

Encryption moves the confidentiality problem to the key. If the principal that can read the ciphertext can also call decrypt, or one administrator can both change the key policy and use the key, encryption at rest adds little. Inventory every key: its purpose, where the material lives, who administers it, who uses it, how it rotates, and which data and backups depend on it.

## Architecture and review signals

- A key policy with `"Principal": "*"` or `kms:*`, or one IAM role holding both administrative actions (`kms:PutKeyPolicy`, `kms:ScheduleKeyDeletion`) and `kms:Decrypt`.
- `kms:CreateGrant` allowed without the `kms:GrantIsForAWSResource` or `kms:ViaService` condition, which lets a user delegate decrypt to another principal.
- One key shared by all tenants, environments or data classes, with no encryption context bound to the record or tenant.
- Data keys stored in plaintext beside the ciphertext, logged, or cached without a bound on time or message count.
- A compliance claim of "FIPS validated" with no certificate number, or a module validated only under FIPS 140-2.
- No alert on key deletion, disabling or policy change.

## Defensive pattern

Use envelope encryption: a data key per object or tenant from `GenerateDataKey`, used locally with an AEAD, stored only in wrapped form, under a key encryption key that never leaves the KMS or HSM. Pass an encryption context (tenant or record identifier) and require it in policy with `kms:EncryptionContext:` conditions so a wrapped key cannot be replayed for another tenant. Split roles: key administrators cannot decrypt, key users cannot change policy, and deletion needs a waiting period and a second approver.

Rotation limits future exposure, not past exposure. AWS KMS automatic rotation (default period 365 days) keeps all earlier key material and does not re-encrypt data or rotate data keys. After a suspected compromise, create a new key and re-encrypt or rewrap. FIPS 140-3 defines four security levels; check the level and certificate on the CMVP list; FIPS 140-2 certificates move to the Historical list after 2026-09-21. Imported key material (BYOK) gives you a copy and an expiry control, but durability becomes your duty. An external key store (HYOK) lets you cut access, yet AWS states the availability and latency risk exceeds the benefit for most workloads. For post-quantum readiness, AES-256 wrapping is not affected by Shor's algorithm, but the RSA wrapping used for import (`RSAES_OAEP_SHA_256`, `RSA_AES_KEY_WRAP_SHA_256`) and classical TLS to the KMS endpoint are. Enable hybrid ML-KEM TLS where offered.

## Verification

In a test account, call `Decrypt` as the application role with a wrong encryption context and expect a failure. Call it as the key administrator role and expect `AccessDeniedException`. Confirm CloudTrail records `Decrypt`, `GenerateDataKey`, `CreateGrant`, `PutKeyPolicy`, `DisableKey` and `ScheduleKeyDeletion`, and that the last four raise an alert. Rotate a key in staging and decrypt a record written before rotation.

## Primary references

- [NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [FIPS 140-3, Security Requirements for Cryptographic Modules](https://csrc.nist.gov/pubs/fips/140-3/final)
- [NIST Cryptographic Module Validation Program](https://csrc.nist.gov/projects/cryptographic-module-validation-program)
- [AWS KMS key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [AWS KMS grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)
- [AWS KMS key rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)
- [AWS KMS importing key material](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys.html)
- [AWS KMS external key stores](https://docs.aws.amazon.com/kms/latest/developerguide/keystore-external.html)
- [AWS KMS hybrid post-quantum TLS](https://docs.aws.amazon.com/kms/latest/developerguide/pqtls.html)
- [Google Cloud KMS envelope encryption](https://cloud.google.com/kms/docs/envelope-encryption)
- [OWASP Key Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html)
