# OCI, Pod confinement and admission policies

## Technical overview and architecture

Namespaces and cgroups isolate resources, capabilities and seccomp reduce authority, admission validates the spec and the kubelet implements execution.

## Prerequisites

Identify runtime OCI, Kubernetes version, CNI, admission, registrations, images and runtimeClasses.

## Invariants and trust boundaries

Pod should operate with appropriate UID, minimum privileges, defined profile and limited mounts. Applying policy requires considering final workload and exceptions by namespace.

## Failure classes, evidence, and false positives

Dry-run or warn can signal without blocking. Mutant Admission can change the final configuration. Fixed Digest confirms the identity of the artifact.

## Authorized assessment and evidence interpretation

Review rendered manifests and PodSpec admitted offline. Use fixtures with restricted context and explicit configuration violation to compare decision.

## Mitigation, contextual impact, and retesting

Apply appropriate profile with planned audit→enforce transition, sign images, fix digest and retest update, init containers and ephemeral containers. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

A spec control does not prove isolation running. Host and runtime layers need independent verification.

## Primary references

- [Primary reference](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

## Related article

- [Kubernetes NetworkPolicy, RBAC and service identity](containers-network-rbac.md)

Origin in CyberSec 2.0.2: `containers-oci-k8s`. The primary source and applicable versions are in the text. SHA-256 of the original body: `533f79fd10c60073a41a03240233c34ddd6efbb968327c2bbf0059dc1633c98a`.
