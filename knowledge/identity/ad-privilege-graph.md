---
id: "identity-ad-privilege-graph"
title: "Active Directory, Kerberos and effective privilege graphs"
domain: "identity"
subdomain: "ad-privilege-graph"
source_id: "microsoft"
source_url: "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["identity-adcs-federation"]
cwe_ids: ["CWE-269"]
attack_ids: []
language: "en"
sha256: "b837da8076f42eb0542e492f5a24ecf3da54826b9da6d4713898d6c9a7ed331d"
---
# Active Directory, Kerberos and effective privilege graphs

## Technical overview and architecture

A KDC issues tickets, LDAP publishes directory attributes, and ACLs govern operations. GPO depends on link, order, and scope. Trust relationships change the origins of accepted identities.

## Prerequisites

Get authorized export of groups, delegations, GPOs, SPNs, ACEs, trusts, replication limits, and LDAP policy.

## Invariants and trust boundaries

Effective administrative access should consider nesting, inheritance, property, GPO scope, SID filtering and service accounts. Group change needs review and track.

## Failure classes, evidence, and false positives

Indirect privileges may result from change permission. Clock failures, DNS or replication may seem to reject identity. Ticket acceptance is distinct from object authorization.

## Authorized assessment and evidence interpretation

Review static graph and compare exported ACE, inheritance, expected token and standard logs. Use fictitious names and SIDs in validating authorization paths.

## Mitigation, contextual impact, and retesting

Reduce delegations and service accounts privileges. Protect administrative stations, review trusts and use change trail. Retest with updated groups and replication completed. Evaluate the impact by the asset, effective authority and the observable condition described in the analysis.

## Limitations and open questions

Without temporal snapshot and controller coverage, the graph represents estimate. GPO effect requires observing applied policy.

## Primary references

- [Primary reference](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory)

## Related article

- [AD CS, federation, MFA and certificate governance](adcs-federation.md)
