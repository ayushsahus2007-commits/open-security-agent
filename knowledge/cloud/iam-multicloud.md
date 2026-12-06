---
id: "cloud-iam-multicloud"
domain: "cloud"
title: "Effective IAM in AWS, Azure, and GCP"
source_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
source_version: "AWS IAM policy evaluation logic / Azure RBAC / Google Cloud IAM allow, deny and principal access boundary policies (2026) / ASVS 5.0 V8"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-732", "CWE-863"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8", "V13"]
attack_ids: ["T1078.004", "T1098.003", "T1548.005"]
related_ids: ["cloud-identity-decision", "cloud-iam-privilege-escalation-paths", "cloud-storage-keys-and-data", "identity-effective-privilege-evidence"]
---
# Effective IAM in AWS, Azure, and GCP

## Control objective

What a principal can do in a cloud is the result of several policy layers evaluated together, not the content of one role. Reviews that read a single policy document miss grants inherited from a parent scope, resource policies that open access from another account, and deny layers that make an apparent grant ineffective. Inventory principals (users, roles, service accounts, managed identities, federated subjects), the hierarchy they sit in, and every policy type attached at each level.

## Architecture and review signals

- AWS: identity policies with `"Action": "*"` or `"Resource": "*"`, role trust policies whose `Principal` is an account root or `*` without `sts:ExternalId` or `aws:PrincipalOrgID` conditions, and resource policies that grant a different account directly.
- AWS: reliance on a permissions boundary or service control policy as if it granted access. Both only limit; an explicit deny in any applicable policy wins.
- Azure: `Owner`, `Contributor` or `User Access Administrator` assigned at management group or subscription scope, since assignments are inherited by every resource group and resource below.
- Azure: custom roles with `*` in `Actions`, or with `DataActions` that expose stored data to identities meant only for management.
- GCP: basic roles (`roles/owner`, `roles/editor`) bound at organization or folder level, bindings to `allUsers` or `allAuthenticatedUsers`, and `roles/iam.serviceAccountTokenCreator` or `roles/iam.serviceAccountUser` on a service account with higher privilege.
- Any provider: long-lived user access keys or service account keys where federation is available, and conditions that test a client-controlled value.

## Defensive pattern

Compute effective access per provider model. In AWS a request is allowed only when no explicit deny applies and an allow survives every applicable limit: service control and resource control policies, the permissions boundary, the session policy, and the identity or resource policy. In Azure, access is the union of role assignments at the resource and all parent scopes, where each role grants its `Actions` minus its `NotActions`, and deny assignments block the result; management plane `Actions` and data plane `DataActions` are separate. In GCP, deny policies are checked before allow policies, allow policies are inherited down organization, folder and project, and principal access boundary policies cap which resources a principal can reach.

Grant at the narrowest scope with predefined or custom roles limited to the needed actions, use short-lived federated credentials, put organization-level deny guardrails on actions nobody should take, and review trust and impersonation edges like direct grants.

## Verification

In a test organization, run `aws iam simulate-principal-policy` for a sample principal and action, then make the real call and compare, since the simulator does not model every policy type. Use IAM Access Analyzer to list resources shared outside the zone of trust. In Azure, run `az role assignment list --assignee <id> --all --include-inherited`. In GCP, run `gcloud asset analyze-iam-policy --organization <id> --identity <principal>` and the Policy Troubleshooter for one allowed and one denied case. For each provider, confirm that a deny guardrail blocks an identity that holds an administrator role.

## Primary references

- [AWS IAM, Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [AWS IAM, Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [Azure RBAC overview](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview)
- [Azure RBAC, Role definitions](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions)
- [Azure RBAC, Deny assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/deny-assignments)
- [Google Cloud IAM, Policy types](https://cloud.google.com/iam/docs/policy-types)
- [Google Cloud IAM, Deny policies](https://cloud.google.com/iam/docs/deny-overview)
