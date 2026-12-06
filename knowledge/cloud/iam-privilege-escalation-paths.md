---
id: "cloud-iam-privilege-escalation-paths"
domain: "cloud"
title: "Cloud IAM privilege escalation paths in AWS, Azure and GCP"
source_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html"
source_version: "AWS IAM User Guide / Azure RBAC documentation / Google Cloud IAM documentation / MITRE ATT&CK"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-266", "CWE-441", "CWE-732"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8"]
attack_ids: ["T1098.003", "T1548.005", "T1078.004"]
related_ids: ["cloud-iam-multicloud", "cloud-identity-decision", "identity-effective-privilege-evidence", "cloud-iac-serverless-edge"]
---
# Cloud IAM privilege escalation paths in AWS, Azure and GCP

## Control objective

A principal that looks limited can often reach administrator through one indirect permission: the right to hand a stronger identity to compute it controls, to edit a policy, or to mint a token for another identity. Inventory every principal that can change IAM, pass or impersonate an identity, or run code on a resource that carries an identity, across all accounts, subscriptions and projects.

## Architecture and review signals

- AWS `iam:PassRole` on `"Resource": "*"` together with a compute-creating action such as `lambda:CreateFunction`, `ec2:RunInstances`, `ecs:RunTask`, `glue:CreateJob` or `cloudformation:CreateStack`, and no `iam:PassedToService` condition.
- AWS self-edit permissions: `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, `iam:AttachUserPolicy`, `iam:AttachRolePolicy`, `iam:PutUserPolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`, `iam:CreateAccessKey` on other users.
- Role trust policies with `"Principal": {"AWS": "*"}`, an entire external account with no condition, a third-party role without `sts:ExternalId`, or a service principal without `aws:SourceArn` or `aws:SourceAccount` (the confused deputy).
- Chains of `sts:AssumeRole` across accounts where each hop is individually reasonable and the end of the chain is an administrator.
- Azure principals holding `Microsoft.Authorization/roleAssignments/write` (Owner, User Access Administrator, Role Based Access Control Administrator) without assignment conditions, and users who can run code on a resource whose managed identity has a broad role, for example through `Microsoft.Compute/virtualMachines/runCommand/action`.
- GCP `iam.serviceAccounts.actAs` (Service Account User) or `iam.serviceAccounts.getAccessToken`, `signJwt`, `signBlob` and `implicitDelegation` (Service Account Token Creator) granted at project level, which covers every service account in the project, and `iam.serviceAccountKeys.create`.

## Defensive pattern

Treat these permissions as administrator-equivalent and grant them on named resources only. In AWS, restrict `iam:PassRole` to specific role ARNs and add `iam:PassedToService`. Require `sts:ExternalId` for third-party roles and `aws:SourceArn` for service principals. Put a permissions boundary on every role that delegated teams can create, with a condition that new roles must carry the same boundary. Apply service control policies that deny IAM changes outside a provisioning role. Boundaries and SCPs only limit; they never grant, and SCPs do not restrict the management account.

In Azure, delegate role assignment with conditions that fix which roles and principal types can be assigned. In GCP, grant `actAs` and token creator on individual service accounts, use deny policies for the impersonation permissions, and enforce the organization policy constraint `iam.disableServiceAccountKeyCreation`.

## Verification

Build the graph instead of reading single policies: for each principal, compute which identities it can reach through pass, assume, impersonate or policy edits, and flag any path ending at an administrator. Query CloudTrail for `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `AttachRolePolicy`, `PutRolePolicy`, `UpdateAssumeRolePolicy` and unusual `AssumeRole` sources. `iam:PassRole` is a permission, not an API call, and produces no CloudTrail event, so search the events that create the receiving resource. Query the Azure Activity Log for `Microsoft.Authorization/roleAssignments/write`. Query GCP Admin Activity logs for `SetIamPolicy`, and enable Data Access audit logs for IAM so that service account token generation is recorded.

## Primary references

- [AWS, Grant a user permissions to pass a role to an AWS service](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)
- [AWS, The confused deputy problem](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)
- [AWS, Permissions boundaries for IAM entities](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
- [AWS Organizations, Service control policies](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [Azure, Delegate role assignment management with conditions](https://learn.microsoft.com/en-us/azure/role-based-access-control/delegate-role-assignments-overview)
- [Microsoft Entra, Managed identities for Azure resources](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/overview)
- [Google Cloud, Roles for service account authentication](https://cloud.google.com/iam/docs/service-account-permissions)
- [Google Cloud, IAM deny policies](https://cloud.google.com/iam/docs/deny-overview)
- [Google Cloud, IAM audit logging](https://cloud.google.com/iam/docs/audit-logging)
- [MITRE ATT&CK T1098.003, Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE ATT&CK T1548.005, Temporary Elevated Cloud Access](https://attack.mitre.org/techniques/T1548/005/)
