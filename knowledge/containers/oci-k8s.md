---
id: "containers-oci-k8s"
title: "OCI, Pod confinement and admission policies"
domain: "containers"
subdomain: "oci-k8s"
source_id: "kubernetes"
source_url: "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["containers-network-rbac"]
cwe_ids: ["CWE-250", "CWE-732"]
attack_ids: []
language: "en"
sha256: "a09d035e20c26aeb268f9c213066eccde415b06d01d04575a0482aa2ea59a5b5"
---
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

- [Kubernetes NetworkPolicy, RBAC and service identity](network-rbac.md)
