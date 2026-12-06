---
id: "cloud-identity-decision"
domain: "cloud"
title: "Reconstructing a cloud IAM decision"
source_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
source_version: "AWS IAM policy evaluation logic and CloudTrail userIdentity / Azure RBAC and Activity Log schema / Google Cloud Audit Logs and Policy Troubleshooter (2026)"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-863", "CWE-269", "CWE-778"]
owasp_ids: ["A01:2025", "A09:2025"]
asvs_chapters: ["V8", "V16"]
attack_ids: ["T1078.004", "T1550.001"]
related_ids: ["cloud-iam-multicloud", "cloud-iam-privilege-escalation-paths", "identity-effective-privilege-evidence", "detection-soc-telemetry-evidence"]
---
# Reconstructing a cloud IAM decision

## Control objective

During an incident or an access review the question is specific: why was this request allowed or denied, for this caller, at this time. Answering from the current policy alone gives wrong conclusions, because the caller may have been a temporary session, the policy may have changed since, and a second service such as a key manager may have made its own decision. Collect the audit event, the policies as they were at the event time, and the delegation chain that produced the caller.

## Architecture and review signals

- AWS CloudTrail `userIdentity.type` of `AssumedRole`: the acting identity is the role in `sessionContext.sessionIssuer.arn`, and the session name in the ARN is chosen by the caller. Follow the earlier `AssumeRole` event to find who assumed it.
- An `errorCode` of `AccessDenied` whose message names the policy type, in the form "with an explicit deny in a service control policy" or "because no identity-based policy allows" the action.
- Azure Activity Log entries where `authorization.scope` is a parent of the resource, which shows an inherited assignment, and `claims` that identify the app or user object ID.
- Google Cloud Audit Logs with `authenticationInfo.serviceAccountDelegationInfo` populated: the `principalEmail` is the impersonated service account, not the original caller. `authorizationInfo[].granted` records each permission check.
- A 403 on an object read where the storage policy allows the caller but the encryption key policy does not.
- No event at all, which can mean data access logging is disabled for that service, not that nothing happened.

## Defensive pattern

Rebuild the decision as a tuple: principal, session, action, resource, conditions, time. First resolve the effective principal by walking role assumption or impersonation back to a human or workload. Second list every policy that applied at that time: organization guardrails, identity policy, session or boundary policy, resource policy, and the policy of any dependent resource such as a KMS key. Third evaluate in the provider's order and name the statement that decided. Record which inputs are missing and mark the conclusion as undetermined when a policy layer or log category is unavailable.

To make this possible later, enable data event and data access logging on sensitive stores, retain configuration history (AWS Config, Azure Activity Log export, Cloud Asset Inventory), require meaningful session names and `sts:SourceIdentity` on role assumption, and redact real identifiers before sharing exports with an assistant.

## Verification

In a test account, create four fixtures: an allowed read, a read blocked by an explicit organization deny, a read blocked by a condition such as source network, and a read allowed by storage policy but denied by the key policy. Trigger each and confirm the audit event contains the fields above and that your reconstruction names the correct deciding policy. Cross-check with `aws iam simulate-principal-policy`, the Google Cloud Policy Troubleshooter, and `az role assignment list --scope <resource-id> --include-inherited`. Disable data access logging in the fixture and confirm the report states undetermined rather than denied.

## Primary references

- [AWS IAM, Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [AWS CloudTrail, userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
- [AWS IAM, Troubleshoot access denied error messages](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html)
- [Azure Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log-schema)
- [Azure RBAC troubleshooting](https://learn.microsoft.com/en-us/azure/role-based-access-control/troubleshooting)
- [Google Cloud, Understanding audit logs](https://cloud.google.com/logging/docs/audit/understanding-audit-logs)
- [Google Cloud Policy Troubleshooter](https://cloud.google.com/policy-intelligence/docs/troubleshoot-access)
