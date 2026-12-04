# Kubernetes NetworkPolicy, RBAC and service identity

## Technical overview and architecture

RBAC decides verbs by resources or subresources. CNI applies network range when it supports NetworkPolicy. Service Tokens link identity to issuer and audience.

## Prerequisites

List pod selector, namespace labels, CNI, RoleBindings, ClusterRoleBindings and ServiceAccounts.

## Invariants and trust boundaries

Input and output isolation depends on selection and applicable policies. No broad binding without motive and control of who can change labels that define boundaries.

## Failure classes, evidence, and false positives

Missing label, role aggregation and additive policy may change the result. Egress denied may be confused with unavailable DNS.

## Authorized assessment and evidence interpretation

Model connection graphs and permission with fictitious manifests. Compare peer allowed and denied, predicted DNS and verbs by namespace.

## Mitigation, contextual impact, and retesting

Use default deny with minimal exceptions, dedicated service accounts, designed tokens and change controls. Retest service paths and label update. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

The effect depends on CNI and implementation. L7 and application identity require additional controls.

## Primary references

- [Primary reference](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

## Related article

- [OCI, Pod confinement and admission policies](containers-oci-k8s.md)

Origin in CyberSec 2.0.2: `containers-network-rbac`. The primary source and applicable versions are in the text. SHA-256 of the original body: `e2529755c57cbd1e697bfb45a91e5e54b81fdc607d3c435640e1ba58e5fa0d3c`.
