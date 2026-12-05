---
id: "cloud-storage-keys-and-data"
title: "Storage, KMS, private network and cloud tenant"
domain: "cloud"
subdomain: "storage-keys-and-data"
source_id: "gcp"
source_url: "https://cloud.google.com/iam/docs/workload-identity-federation"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cloud-iam-multicloud"]
cwe_ids: ["CWE-321", "CWE-922"]
attack_ids: []
language: "en"
sha256: "f304f06916897b4ba3995229ae6fb3d6c7a1004720b18393ffa8ba98fccd4866"
---
# Storage, KMS, private network and cloud tenant

## Technical overview and architecture

Private endpoints control path. Workload, feature, and KMS identities control key operation and use. Envelope encryption separates data key and wrapping key.

## Prerequisites

Mapeie buckets, private endpoints, keys, CMBs, service accounts, backups and audit logs per plan.

## Invariants and trust boundaries

Reading needs data and key authorization as integration. Backup and restore preserve tenant. Logging policies cover relevant data plan and control plan.

## Failure classes, evidence, and false positives

Protected object in the main endpoint may have another access path. Restore may lose tenant metadata. Absence of log may indicate disabled category.

## Authorized assessment and evidence interpretation

Compare policy fixtures and access of the same object along the normal path and recovery. Review KMS usage per version, main and fictitious ID request.

## Mitigation, contextual impact, and retesting

Separate keys by relevant boundary, restrict IAM, force defined network paths and enable appropriate data access logs. Retest recovery and revocation. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

Private endpoint does not define object authorization. Log latency or replication affects conclusions.

## Primary references

- [Primary reference](https://cloud.google.com/iam/docs/workload-identity-federation)
- [Additional reference](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview)
- [Additional reference](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)

## Related article

- [Effective IAM in AWS, Azure, and GCP](iam-multicloud.md)
