---
id: "containers-oci-k8s"
domain: "containers"
title: "OCI images, Pod confinement and admission policies"
source_url: "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
source_version: "Kubernetes Pod Security Standards, Pod Security Admission, ValidatingAdmissionPolicy and encryption at rest docs (2026) / Sigstore policy-controller"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-250", "CWE-732", "CWE-494", "CWE-312"]
owasp_ids: ["A02:2025", "A03:2025", "A08:2025"]
asvs_chapters: ["V13", "V14"]
attack_ids: ["T1610", "T1611", "T1525"]
related_ids: ["containers-network-rbac", "containers-container-escape-runtime-hardening", "supply-chain-provenance-sbom", "systems-linux-confinement"]
---
# OCI images, Pod confinement and admission policies

## Control objective

Whoever can create a Pod decides what code runs and with which kernel privileges. Without admission control, a manifest can pull an unverified image, run privileged, mount the host filesystem and leave the container. Separately, Kubernetes Secrets are stored in etcd without encryption unless the API server is configured otherwise, so an etcd backup holds every credential in clear text. Inventory image sources, admission controllers and their failure mode, Pod Security levels per namespace, and the API server encryption configuration.

## Architecture and review signals

- Images referenced by mutable tag instead of `registry/name@sha256:<digest>`, pulled from registries outside an allow list, with no signature or provenance check at admission.
- Namespaces without the label `pod-security.kubernetes.io/enforce`, or with only `warn` and `audit` set. Those modes report violations and still admit the Pod.
- Pod specs with `privileged: true`, `hostNetwork`, `hostPID`, `hostIPC`, `hostPath` volumes, added capabilities, or `allowPrivilegeEscalation` not set to false.
- Admission webhooks with `failurePolicy: Ignore`, or with namespace selectors that exempt more than system namespaces.
- Policies that check `containers` and skip `initContainers` and `ephemeralContainers`.
- A kube-apiserver with no `--encryption-provider-config`, or a configuration whose first provider for `secrets` is `identity`.
- Secrets passed as environment variables, which are readable through `/proc/<pid>/environ` and inherited by child processes, and broad `get` on Secrets in RBAC.

## Defensive pattern

Enforce the Restricted Pod Security Standard on application namespaces through Pod Security Admission: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and `seccompProfile.type` of `RuntimeDefault` or `Localhost`. Use Baseline only where a workload has a documented need, and Privileged only for system components. Add ValidatingAdmissionPolicy or a policy engine for rules the standards do not cover: registry allow list, digest pinning, and required signature or SLSA provenance verified against the expected signer identity. Set webhooks that enforce security to `failurePolicy: Fail`.

Enable encryption at rest for Secrets with a `kms` provider listed first in the `EncryptionConfiguration`, keep the key outside the cluster, and rewrite existing Secrets after enabling it. Restrict direct etcd access and protect its backups. Mount Secrets as files or use an external secret store, and scope RBAC so workloads read only the named Secrets they need.

## Verification

In a test cluster, preview enforcement with `kubectl label --dry-run=server --overwrite ns --all pod-security.kubernetes.io/enforce=restricted` and review the warnings. Apply fixtures for a privileged Pod, a `hostPath` mount, a root user, and an init container that adds a capability; each must be rejected. Deploy an unsigned image and an image by tag and expect denial from the image policy. Stop the policy webhook and confirm Pod creation fails closed. Create a Secret, read its key under `/registry/secrets/` with `etcdctl`, and confirm the value begins with the `k8s:enc:` provider prefix rather than readable text.

## Primary references

- [Kubernetes, Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Kubernetes, Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [Kubernetes, Validating Admission Policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
- [Kubernetes, Encrypting confidential data at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [Kubernetes, Secrets](https://kubernetes.io/docs/concepts/configuration/secret/)
- [Kubernetes, Images](https://kubernetes.io/docs/concepts/containers/images/)
- [Sigstore policy-controller](https://docs.sigstore.dev/policy-controller/overview/)
