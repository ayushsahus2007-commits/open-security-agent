---
id: "containers-network-rbac"
domain: "containers"
title: "Kubernetes NetworkPolicy, RBAC and service identity"
source_url: "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"
source_version: "Kubernetes documentation: RBAC good practices, Network Policies, Service Accounts (2026) / ASVS 5.0 V8"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-732", "CWE-284"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8", "V13"]
attack_ids: ["T1098.006", "T1552.007", "T1613"]
related_ids: ["containers-oci-k8s", "containers-container-escape-runtime-hardening", "cloud-iam-privilege-escalation-paths", "systems-linux-confinement"]
---
# Kubernetes NetworkPolicy, RBAC and service identity

## Control objective

A compromised pod becomes a cluster compromise through two defaults: every pod can open a connection to every other pod, and every pod receives a service account token that the API server accepts. If that service account holds one escalating permission, the attacker reads all Secrets or grants itself cluster-admin. Inventory Roles and ClusterRoles, their bindings and subjects, the ServiceAccount of each workload, the NetworkPolicy objects in each namespace, and the network plugin that enforces them.

## Architecture and review signals

- Kubernetes RBAC rules with `*` in `verbs`, `resources` or `apiGroups`, and bindings to `cluster-admin` or to the groups `system:authenticated` or `system:masters`.
- The `escalate` or `bind` verb on `roles` or `clusterroles`, or `impersonate` on `users`, `groups` or `serviceaccounts`. Each lets the holder obtain rights it was not granted.
- `get`, `list` or `watch` on `secrets`. A `list` response contains the Secret contents, so it is not a metadata-only permission.
- `create` on `pods` or on workload controllers in a namespace, which allows mounting any Secret or ServiceAccount of that namespace, and `create` on `serviceaccounts/token`.
- Access to `nodes/proxy`, which reaches the kubelet API and command execution in pods on that node.
- Workloads running as the `default` ServiceAccount with the token automounted, when the application never calls the Kubernetes API.
- Namespaces with no NetworkPolicy, policies that set only `Ingress` so egress to the API server, the metadata endpoint and the internet stays open, or a network plugin that does not implement NetworkPolicy, in which case the objects are accepted and have no effect.

## Defensive pattern

Bind namespaced Roles with explicit resources and verbs to one dedicated ServiceAccount per workload; avoid ClusterRoleBindings for application identities. Reserve `escalate`, `bind`, `impersonate`, wildcard rules and Secret reads for a small audited set of administrators and controllers. Set `automountServiceAccountToken: false` on the ServiceAccount or the Pod spec, and where API access is needed use a projected, audience-bound, short-lived token rather than a long-lived Secret-based token.

In every namespace apply a default deny NetworkPolicy with `podSelector: {}` and `policyTypes: [Ingress, Egress]`, then add allow rules per workload by pod and namespace labels, including an explicit egress rule for DNS. Control who can change the labels that policies select on, since relabeling a namespace or pod moves it across the boundary.

## Verification

In a test cluster, run `kubectl auth can-i --list --as=system:serviceaccount:<ns>:<sa> -n <ns>` for each workload identity and flag any of the escalating verbs above. Check specific cases with `kubectl auth can-i list secrets --as=system:serviceaccount:<ns>:<sa>` and expect `no`. Find wide bindings with `kubectl get clusterrolebindings -o json` filtered on `cluster-admin`. From a pod in namespace A, attempt a TCP connection to a service in namespace B and to an external address; with default deny both must time out, and the allowed peer must still connect. Start a pod with automount disabled and confirm `/var/run/secrets/kubernetes.io/serviceaccount/token` is absent.

## Primary references

- [Kubernetes, Role Based Access Control good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- [Kubernetes, Using RBAC authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [Kubernetes, Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes, Service Accounts](https://kubernetes.io/docs/concepts/security/service-accounts/)
- [Kubernetes, Configure service accounts for pods](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)
- [MITRE ATT&CK T1098.006, Additional Container Cluster Roles](https://attack.mitre.org/techniques/T1098/006/)
