---
id: "foundations-graphs"
domain: "foundations"
title: "Graphs, transitive reachability, and governance"
source_url: "https://bloodhound.specterops.io/"
source_version: "BloodHound documentation / AWS IAM Access Analyzer / MITRE ATT&CK Enterprise"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-732", "CWE-1395"]
owasp_ids: ["A01:2025", "A03:2025"]
asvs_chapters: ["V8"]
attack_ids: ["T1069", "T1482", "T1098", "T1078"]
related_ids: ["identity-ad-privilege-graph", "cloud-iam-privilege-escalation-paths", "identity-effective-privilege-evidence", "containers-network-rbac"]
---
# Graphs, transitive reachability, and governance

## Control objective

Privilege is transitive. A principal that can edit a group, assume a role, change a pipeline or reset a password controls whatever that node can reach, however many hops away. Reviews that read permissions entry by entry miss this; attackers plan with it. The same structure governs dependencies, where a flaw three levels down is still in the product. The cost is a low-privilege foothold that becomes directory or cloud administrator through a chain of grants that each looked reasonable. Inventory the nodes (users, groups, roles, service accounts, hosts, pipelines, repositories, secrets) and the edges (member-of, can-assume, can-write, can-reset, runs-as, has-session, depends-on).

## Architecture and review signals

- Edges that give control without looking like administration: Active Directory `GenericAll`, `WriteDacl`, `WriteOwner`, `ForceChangePassword` and `AddMember`; cloud `iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachUserPolicy` and role trust policies with broad principals; the Kubernetes `escalate`, `bind` and `impersonate` verbs.
- Group nesting or role chains deeper than the documentation shows, and cycles.
- Hub identities: one CI runner or service account with write access to many repositories or deploy rights to many environments.
- Privileged users with sessions on lower-tier machines, which adds a credential-theft edge from that machine to their privileges.
- Trust edges that cross a boundary: cross-account roles, domain trusts, workload identity federation with wildcard subjects, secrets shared between environments.
- Dependency graphs with unpinned ranges, transitive packages nobody owns, and install-time scripts.
- Access reviews that list direct members only ("who is in Domain Admins") with no reachability query behind them.

## Defensive pattern

Model access as a directed graph and ask reachability questions: starting at every unprivileged or internet-exposed node, does any path reach a tier-0 asset. Remove the edges that lie on the most paths first, since one choke point can cut many routes. Enforce tiering so no edge runs from a lower tier to a higher one. Replace standing privilege with time-bound elevation, and scope trust policies to exact principals with conditions.

Collect the graph on a schedule and on change, and compare it to the last collection: a new path to tier 0 is an alert, not a report item. For software, pin versions with lockfiles and keep a component inventory so a transitive advisory can be traced to the products that ship it.

## Verification

In an owned environment, collect with the BloodHound collectors and run shortest-path queries from `Domain Users` and from a low-privilege test principal to tier-0 groups; the expected result is no path. In cloud accounts, review IAM Access Analyzer findings for external and unused access. In a cluster, run `kubectl auth can-i --list --as=system:serviceaccount:<namespace>:<name>` for each workload identity. List transitive dependencies with `npm ls --all`, `go mod graph` or `pipdeptree`. Validate the method with a fixture: add a lab user with `WriteDacl` on a privileged group and confirm the query reports the new path.

## Primary references

- [BloodHound documentation](https://bloodhound.specterops.io/)
- [AWS IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html)
- [MITRE ATT&CK T1069: Permission Groups Discovery](https://attack.mitre.org/techniques/T1069/)
- [MITRE ATT&CK T1098: Account Manipulation](https://attack.mitre.org/techniques/T1098/)
- [deps.dev documentation](https://docs.deps.dev/)
- [CWE-269: Improper Privilege Management](https://cwe.mitre.org/data/definitions/269.html)
