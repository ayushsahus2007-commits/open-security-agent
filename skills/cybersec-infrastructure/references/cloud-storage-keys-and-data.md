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

- Effective IAM in AWS, Azure, and GCP

Origin in CyberSec 2.0.2: `cloud-storage-keys-and-data`. The primary source and applicable versions are in the text. SHA-256 of the original body: `3fa73f94cc7188faedd422f0609618552cf13a6acc123eb86fb4c1318b6561eb`.
