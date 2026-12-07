---
name: cybersec-infrastructure
description: "Review access, network controls, deployment configuration and workload isolation."
---

# Infrastructure and cloud review

1. Use authorized exports, project manifests and local inventories. Distinguish declared values from evaluated policy and runtime evidence.
2. Check identity, access grants, network boundaries, container isolation, overrides and approved exceptions.
3. Recommend a minimal control and review its effect on isolation, availability and logging using fictional fixtures or authorized after-evidence.

## Reference material

- [Reconstructing a cloud IAM decision](references/cloud-identity-decision.md)
- [Storage, KMS, private network and cloud tenant data](references/cloud-storage-keys-and-data.md)
- [Kubernetes NetworkPolicy, RBAC and service identity](references/containers-network-rbac.md)
- [OCI images, Pod confinement and admission policies](references/containers-oci-k8s.md)
- [DNSSEC, IPv6 and segmentation on routed networks](references/networking-dns-segmentation.md)
- [TLS 1.3, QUIC and trust in proxies](references/networking-tls-quic.md)
- [Database listener exposure: Oracle TNS listener as the worked example](references/networking-oracle-listener.md)
- [Linux services and isolation: namespaces, cgroups, capabilities, seccomp and LSMs](references/systems-linux-confinement.md)
- [Post-quantum migration: ML-KEM, ML-DSA and hybrid key exchange](references/cryptography-post-quantum-migration.md)
- [Post-quantum implementation pitfalls: side channels, fault injection and stateful signing](references/cryptography-pqc-side-channels-implementation.md)
- [Post-quantum tokens, JOSE/COSE sizing, composite PKI and KMS envelopes](references/cryptography-pqc-tokens-jose-cose-pki.md)
- [Cryptographic inventory (CBOM) and crypto-agility](references/cryptography-crypto-agility-inventory.md)
- [TLS configuration and certificate lifecycle](references/cryptography-tls-configuration-certificate-lifecycle.md)
- [Key management with KMS and HSM](references/cryptography-key-management-kms-hsm.md)
- [Secrets management: stores, workload identity, rotation and leak response](references/data-secrets-management.md)
- [Cloud IAM privilege escalation paths in AWS, Azure and GCP](references/cloud-iam-privilege-escalation-paths.md)
- [Container escape and runtime hardening](references/containers-container-escape-runtime-hardening.md)
- [WebRTC security: signaling authentication, DTLS-SRTP, TURN relays and ICE privacy](references/networking-webrtc-media-signaling.md)
