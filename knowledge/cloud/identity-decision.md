---
id: "cloud-identity-decision"
title: "Reconstructing a cloud IAM decision"
domain: "cloud"
subdomain: "identity-decision"
source_id: "aws"
source_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.340842+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cloud-iam-multicloud"]
cwe_ids: ["CWE-269", "CWE-732"]
attack_ids: []
language: "en"
sha256: "25ddfd572cbff64cddca5634a70c6036c1cc8ce100799a2d5e2fb01bd3e6ffae"
---
# Reconstructing a cloud IAM decision

## Technical overview and architecture

Model a decision like `principal, session, action, resource, conditions, time`. The same ARN or email displayed on a log can be a stable identity, a temporary session or an interposed identity. The control plane and data plane can consult different authorities. An explicit decision preserves the chain until the resource, KMS and network boundary when relevant.

## Prerequisites

Gather desired configuration, effective configuration at event time, organization and resource policies, logs, service scope and delegated identities. Capture origin and timestamp of each export. Apply redaction on real identifiers before passing material to an LLM.

## Invariants and boundaries

1. Determine the main effective and delegation path that results in it.
2. Evaluate organizational restrictions, identity, session, resource and conditions according to provider and service.
3. Group documents on behalf, organization and resource classification. Evaluate KMS and associated resources as additional decisions.
4. Register which set of policies is missing and the impact that this has on the conclusion.

In AWS, an explicit deny applicable prevails. The semantics of resource policies depends on which main statement grants, even if granted to a session. AWS policy simulator and real decision do not have identical coverage. In Azure, check scope, inheritance, deny claims and distinction between actions and dataActions. In GCP, separate allow, deny, conditional and access policies relevant to the type of resource.

## Evidence, safe assessment and false positives

Use a synthetic table with read grant, session limit, resource policy, key policy and data plan event. Register the four scenarios: authorized with track; explicitly blocked; blocked by condition; undetermined by missing rule. Compare the result with synthetic logs and a snapshot exported by the owner. A 403 error may result from expired policy, token, inadequate context or network layer of the service. A successful console access can use another identity or endpoint. None of these signals, isolated, closes the root cause.

## Mitigation and retest

Remove unnecessary concessions of broad scope and maintain dedicated identities. Restrict delegation by verifiable claims and resource scope. Register and rollback controlled policy changes, with evidence collected before and after propagation. Retest valid operation, other feature, main revoked, network boundary and access after rotation. For each line, register service, configuration version, moment, decision and log reference.

## Limitations

Policy and analysis tools cover specific services. Incomplete logs can support verification of absence of telemetry, with effective authorization still undetermined.

## Primary references

- [AWS IAM Policy Evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Azure RBAC](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview)
- [Google IAM overview](https://cloud.google.com/iam/docs/overview)
- [Multicloud AMI View](iam-multicloud.md)
