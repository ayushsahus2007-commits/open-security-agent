---
id: "cloud-storage-keys-and-data"
domain: "cloud"
title: "Storage, KMS, private network and cloud tenant data"
source_url: "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html"
source_version: "Amazon S3 security best practices and AWS KMS key policies / Azure Storage authorization / Google Cloud Storage public access prevention and CMEK (2026) / ASVS 5.0 V14"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-732", "CWE-922", "CWE-311", "CWE-668"]
owasp_ids: ["A01:2025", "A02:2025", "A04:2025"]
asvs_chapters: ["V14", "V11", "V13"]
attack_ids: ["T1530", "T1619", "T1485"]
related_ids: ["cloud-iam-multicloud", "cryptography-key-management-kms-hsm", "data-export-lifecycle", "apis-tenant-isolation"]
---
# Storage, KMS, private network and cloud tenant data

## Control objective

Object storage leaks through four paths: a public or cross-account grant on the bucket, a bearer URL or account key that bypasses identity, a key policy broader than the data policy, and a copy (replica, snapshot, export) that does not carry the original restrictions. Inventory buckets and containers, their policies and ACLs, the keys that encrypt them and who can use those keys, network paths to the storage endpoint, and every replication or backup target.

## Architecture and review signals

- AWS S3 with any of the four Block Public Access settings off (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) at account or bucket level, or a bucket policy with `"Principal": "*"` and no restricting condition.
- Azure storage accounts with `allowBlobPublicAccess` true or `allowSharedKeyAccess` not set to false. Account keys and account SAS tokens grant access outside Microsoft Entra ID and role assignments.
- Google Cloud Storage buckets without public access prevention `enforced` or without uniform bucket-level access, which leaves per-object ACLs in force.
- Presigned URLs or SAS tokens with long expiry, write permission, or no path restriction, issued by a role that can read every tenant prefix.
- A KMS key policy that delegates to the whole account or to `*`, or `kms:Decrypt` granted with no `kms:ViaService` or encryption context condition.
- One bucket and one key shared by all tenants, with isolation only in application code that builds the object key from request input.
- A private endpoint treated as authorization. It restricts the network path; the object policy still decides access.

## Defensive pattern

Turn on the provider-wide public access block and enforce it with organization policy. Disable ACLs (S3 Object Ownership `BucketOwnerEnforced`, uniform bucket-level access) and shared key authorization so that every request is evaluated by IAM. Deny requests without TLS (`aws:SecureTransport` false) and requests from outside the expected VPC endpoint or organization. Encrypt with customer-managed keys, separate key administrators from key users, scope use to the storage service and to a tenant-specific encryption context, and keep the deletion waiting period and key rotation enabled.

For multi-tenant data, derive the prefix from the authenticated tenant on the server, issue short-lived credentials or URLs scoped to that prefix, and apply the same policy, key and logging settings to replicas, backups and export buckets. Enable versioning or soft delete and data access logs on sensitive stores.

## Verification

In a test account, request an object anonymously and with a principal from another account; both must fail. Attempt a plain HTTP request and expect denial. With a principal that holds storage read but no key permission, expect `AccessDenied` from KMS. Generate a presigned URL for tenant A and try a tenant B object key with it. Run `aws s3api get-public-access-block`, `az storage account show --query "{public:allowBlobPublicAccess,key:allowSharedKeyAccess}"` and `gcloud storage buckets describe` and compare with policy. Restore a backup into a scratch bucket and confirm its policy, encryption key and logging match the source.

## Primary references

- [Amazon S3 security best practices](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)
- [Amazon S3, Blocking public access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [AWS KMS, Key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [Azure Storage, Prevent Shared Key authorization](https://learn.microsoft.com/en-us/azure/storage/common/shared-key-authorization-prevent)
- [Azure Storage, Remediate anonymous read access](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent)
- [Google Cloud Storage, Public access prevention](https://cloud.google.com/storage/docs/public-access-prevention)
- [Google Cloud Storage, Uniform bucket-level access](https://cloud.google.com/storage/docs/uniform-bucket-level-access)
- [Google Cloud KMS, Customer-managed encryption keys](https://cloud.google.com/kms/docs/cmek)
