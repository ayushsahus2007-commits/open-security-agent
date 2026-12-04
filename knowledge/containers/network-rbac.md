---
id: "containers-network-rbac"
title: "Kubernetes NetworkPolicy, RBAC and service identity"
domain: "containers"
subdomain: "network-rbac"
source_id: "kubernetes"
source_url: "https://kubernetes.io/docs/concepts/services-networking/network-policies/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["containers-oci-k8s"]
cwe_ids: ["CWE-269", "CWE-653"]
attack_ids: []
language: "en"
sha256: "fd21a59c5bfc334b186e1a09e6cd403789e86ba18d7e3414171324873708b3c4"
---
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

- [OCI, Pod confinement and admission policies](oci-k8s.md)
