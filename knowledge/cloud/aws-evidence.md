---
id: "cloud-aws-evidence"
domain: "cloud"
title: "AWS Access Analyzer triage and evidence handoff"
source_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html"
source_version: "AWS IAM Access Analyzer user guide and ListFindings API (2026) / ASVS 5.0 V8"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-732", "CWE-284"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8", "V13"]
attack_ids: ["T1530", "T1078.004"]
related_ids: ["cloud-iam-multicloud", "cloud-identity-decision", "cloud-storage-keys-and-data", "governance-evidence-reporting"]
---
# AWS Access Analyzer triage and evidence handoff

## Control objective

IAM Access Analyzer external access findings list resources whose policies grant access to a principal outside the analyzer's zone of trust (one account or the whole organization). Teams misuse the output in two ways: they treat an empty list as proof of no exposure, or they archive findings without recording why the grant is intended. Either way an unintended grant stays in place. Inventory the analyzers per account and Region, their zone of trust, the archive rules, and the exports handed to reviewers.

## Architecture and review signals

- No analyzer in a Region that holds resources. Analyzers are regional, so each Region in use needs one.
- An account-level zone of trust in an organization, which reports every sibling account as external, or an organization-level one where the review question is about access between accounts.
- A finding with `status` `ACTIVE` and `isPublic` false closed as harmless. A specific external `principal` can still read the resource.
- Archive rules that match broadly, for example on a whole account ID or resource type, and hide new grants automatically.
- An export produced from one page of `list-findings`. A `nextToken` in the response means more findings exist.
- Findings used to answer a question they cannot answer: whether a proposed change is safe (use policy checks on the template) or whether access was used (use CloudTrail).

## Defensive pattern

Choose the input by the question. An external grant under review needs the finding plus the resource policy, the recorded exception and the owner. A proposed policy change needs the policy diff and infrastructure-as-code checks. Detection of recurrence needs the expected event, routing and a sample alert. Confirmation of a fix needs a fresh export and the effective configuration.

For each finding record `id`, `resource`, `resourceType`, `resourceOwnerAccount`, `principal`, `action`, `condition`, `isPublic` and `status`, then decide: intended and documented (archive with a narrow rule naming the principal), or unintended (change the policy and wait for `RESOLVED`). `ARCHIVED` and `RESOLVED` records are history, not current state. Keep raw exports and reports with real finding IDs private.

To triage offline, run `python3 -m open_security_agent aws-findings examples/aws-findings.json` on the synthetic data, or pass an existing JSON export from the AWS CLI `list-findings` operation of an external access analyzer. The importer does not query AWS. It preserves the finding ID, original array position, upstream status, visibility indicator and input hash; resource identifiers, principals, raw actions and conditions stay in the original export.

## Verification

In a test account, create a bucket policy that grants read to a second test account and confirm an `ACTIVE` finding appears for that principal with `isPublic` false. Run `aws accessanalyzer list-findings --analyzer-arn <arn>` to completion, following `nextToken`, and compare the count with the console. Import the export and check that array positions and IDs match the source file and that an export still containing `nextToken` is reported with pagination `more-records-indicated`. Remove the grant, rescan the resource and confirm the status becomes `RESOLVED`.

## Primary references

- [AWS IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html)
- [AWS IAM Access Analyzer findings](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html)
- [AWS CLI, accessanalyzer list-findings](https://docs.aws.amazon.com/cli/latest/reference/accessanalyzer/list-findings.html)
- [IAM Access Analyzer API, FindingSummary](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_FindingSummary.html)
