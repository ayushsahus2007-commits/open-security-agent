---
id: "detection-ransomware-resilience-incident-response"
domain: "detection"
title: "Ransomware resilience and incident response"
source_url: "https://csrc.nist.gov/pubs/sp/800/61/r3/final"
source_version: "NIST SP 800-61 Rev. 3 (April 2025) / CISA #StopRansomware Guide / MITRE ATT&CK"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-778"]
owasp_ids: ["A09:2025"]
asvs_chapters: []
attack_ids: ["T1486", "T1490", "T1489", "T1485"]
related_ids: ["detection-edr-response", "detection-soc-telemetry-evidence", "forensics-timeline", "data-secrets-management"]
---
# Ransomware resilience and incident response

## Control objective

Ransomware operators encrypt production data only after they have taken the means of recovery: they delete snapshots, wipe backup catalogs and use domain administrator rights to reach the backup console. Inventory every backup system and repository, the identities that can delete or shorten retention, hypervisor and storage consoles, and for each critical service the recovery time objective (RTO) and recovery point objective (RPO) with the date they were last proven.

## Architecture and review signals

- Backup servers joined to the production Active Directory domain, or backup operators who sign in with the same accounts used for daily administration.
- Repositories reachable over SMB or NFS from ordinary servers, with no immutability and no offline copy.
- Cloud backups in the same account and under the same roles as the workloads, with no object lock and no restricted delete.
- Hypervisor, storage array and backup consoles without MFA, or reachable from user networks.
- Restore tests that are never run, or that restore one file and record no timing.
- No detection for `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog` or `bcdedit /set {default} recoveryenabled no` (T1490), for mass stopping of database and backup services (T1489), or for bulk file renames and high-entropy rewrites (T1486).

## Defensive pattern

Apply 3-2-1-1-0: three copies, on two media types, one off site, one immutable or offline, and zero errors after automated restore verification. Use write-once storage for the immutable copy, for example S3 Object Lock in compliance mode, where a locked object version cannot be deleted by any user, including the account root. Run the backup plane as a separate trust domain: its own identity source or local accounts with phishing-resistant MFA, a dedicated management network, a separate cloud account, and approval by two people for retention changes and deletions. Encrypt backups and keep the keys recoverable without production systems.

Organize response as NIST SP 800-61 Rev. 3 maps it to CSF 2.0. Detect: analyse adverse events (DE.AE) from EDR, identity and backup audit logs. Respond: execute the plan (RS.MA), then contain and eradicate (RS.MI) by isolating segments, disabling compromised accounts and resetting privileged credentials before any restore. Recover: execute the recovery plan (RC.RP), verify backup integrity before use, rebuild identity systems first, and restore into a clean network so that reconnected systems are not reinfected.

## Verification

Each quarter, restore a full critical service into an isolated network from the immutable copy only, and record measured RTO and RPO against the targets. From a production administrator account in a test tenant, try to delete a backup, shorten retention and remove an object lock; each must fail and raise an alert. On a lab host, run the shadow copy deletion commands and a simulated mass rename and confirm detections fire within the agreed time.

## Primary references

- [NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [CISA #StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide)
- [NIST IR 8374, Ransomware Risk Management: A Cybersecurity Framework Profile](https://csrc.nist.gov/pubs/ir/8374/final)
- [MITRE ATT&CK T1486, Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1490, Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)
- [MITRE ATT&CK T1489, Service Stop](https://attack.mitre.org/techniques/T1489/)
- [MITRE ATT&CK T1485, Data Destruction](https://attack.mitre.org/techniques/T1485/)
- [Amazon S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
- [Azure immutable storage for blob data](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview)
- [Veeam, the 3-2-1 backup rule and 3-2-1-1-0](https://www.veeam.com/blog/321-backup-rule.html)
