---
name: cybersec-infrastructure
description: "Review access, network controls, deployment configuration and workload isolation."
---

# Infrastructure and cloud review

1. Use authorized exports, project manifests and local inventories. Distinguish declared values from evaluated policy and runtime evidence.
2. Check identity, access grants, network boundaries, container isolation, overrides and approved exceptions.
3. Recommend a minimal control and review its effect on isolation, availability and logging using fictional fixtures or authorized after-evidence.

## Reference material

- [Cloud IAM decisions](references/cloud-identity-decision.md)
- [Cloud storage and keys](references/cloud-storage-keys-and-data.md)
- [Kubernetes network policy and RBAC](references/containers-network-rbac.md)
- [OCI and pod confinement](references/containers-oci-k8s.md)
- [Network segmentation](references/networking-dns-segmentation.md)
- [TLS and proxy trust](references/networking-tls-quic.md)
- [Oracle Net listener evidence](references/networking-oracle-listener.md)
- [Linux service isolation](references/systems-linux-confinement.md)
