---
id: "offensive-cloud-identity-escalation"
domain: "offensive"
title: "Cloud identity and privilege escalation paths"
source_url: "https://attack.mitre.org/techniques/T1098/003/"
source_version: "MITRE ATT&CK v20.1 (October 2026) / Cloud Security Alliance CCM / provider IAM documentation"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-266", "CWE-732", "CWE-863"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8", "V13"]
attack_ids: ["T1078.004", "T1098.001", "T1098.003", "T1548.005", "T1552.005", "T1580", "T1619", "T1538", "T1526", "T1087.004"]
related_ids: ["cloud-iam-privilege-escalation-paths", "cloud-iam-multicloud", "cloud-identity-decision", "cloud-storage-keys-and-data", "offensive-reconnaissance-attack-surface"]
---
# Cloud identity and privilege escalation paths

## Control objective

In cloud the network perimeter matters less than the identity graph: compromise is usually a chain of IAM grants that lets one principal assume or modify another with more power. The recurring moves are using valid cloud accounts and keys (T1078.004), adding credentials or roles to a principal you already control (T1098.001/.003), assuming elevated access (T1548.005), and reading the instance metadata service to steal a workload's role credentials (T1552.005). Discovery of the estate (T1580, T1619, T1538, T1526, T1087.004) feeds the search for an escalation edge. A test enumerates the shortest path from an initial principal to a tenant-admin or data-owning role; the defence is least privilege, no standing admin, and a logged, reviewed identity graph. See the cloud IAM privilege-escalation-paths note for the per-provider edges.

## Architecture and review signals

- Principals that can grant themselves power: `iam:PassRole` with a permissive service trust, `iam:CreatePolicyVersion` or `AttachUserPolicy`, Azure role-assignment write or `Microsoft.Authorization/*`, and GCP `iam.serviceAccounts.actAs` or service-account key creation (T1098.003, T1548.005).
- Workloads reachable over SSRF whose metadata service hands out role credentials without session-protected (IMDSv2-style) access (T1552.005) — cross-reference the SSRF note.
- Long-lived access keys, active-but-unused credentials, and keys committed to code, images or CI logs (T1078.004).
- Over-broad trust: wildcard principals in resource policies, cross-account roles with weak external-ID or condition checks, and public or confused-deputy access to storage (T1619).
- No tenant-wide logging (CloudTrail, Activity Log, Cloud Audit Logs), so discovery and role changes are invisible.

## Defensive pattern

Grant least privilege and remove standing administrative access in favour of just-in-time, approved elevation. Treat `PassRole`, `actAs` and role-assignment-write as tier-0 permissions and restrict them. Require session-oriented metadata (IMDSv2) and block the metadata IP at application egress; fix the SSRF that would reach it. Prefer workload identity federation and short-lived credentials over static keys, and detect and disable unused keys. Scope resource and trust policies to specific principals with conditions, never wildcards, and keep storage private by default. Enable organization-wide logging and guardrails (AWS SCPs, Azure Policy, GCP organization policy) that a single compromised account cannot disable.

## Verification

With authorization, enumerate effective permissions and report the shortest escalation path, naming the exact grant that enables each hop and capturing it as evidence (the policy statement, the trust relationship) rather than taking over the tenant. Confirm IMDSv2 is enforced and the metadata endpoint is unreachable from application code. Confirm the control plane logs the discovery and role-change actions and that guardrails block the dangerous ones. Reconstruct each decision with the toolkit's IAM-decision evidence model and re-test after remediation.

## Primary references

- [MITRE ATT&CK T1098.003, Account Manipulation: Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE ATT&CK T1552.005, Unsecured Credentials: Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/)
- [MITRE ATT&CK T1078.004, Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/)
- [Cloud Security Alliance, Cloud Controls Matrix](https://cloudsecurityalliance.org/research/cloud-controls-matrix)
- [MITRE CWE-269: Improper Privilege Management](https://cwe.mitre.org/data/definitions/269.html)
