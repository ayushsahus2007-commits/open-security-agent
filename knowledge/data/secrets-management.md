---
id: "data-secrets-management"
domain: "data"
title: "Secrets management: stores, workload identity, rotation and leak response"
source_url: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
source_version: "OWASP Secrets Management Cheat Sheet / Kubernetes documentation (Secrets, encryption at rest) / ASVS 5.0 V13"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-798", "CWE-522", "CWE-526", "CWE-312", "CWE-532"]
owasp_ids: ["A02:2025", "A07:2025"]
asvs_chapters: ["V13", "V14"]
attack_ids: ["T1552", "T1552.001", "T1552.007"]
related_ids: ["supply-chain-ci-secrets", "cloud-storage-keys-and-data", "cryptography-key-management-kms-hsm", "data-pii-logging-error-handling"]
---
# Secrets management: stores, workload identity, rotation and leak response

## Control objective

A static credential in a repository, image, environment dump or log works for anyone who reads it, from anywhere, until someone revokes it. Inventory every secret: database passwords, API keys, signing keys, cloud access keys, webhook secrets and service account tokens, with owner, storage location, consumers, expiry and tested rotation steps.

## Architecture and review signals

- Literal credentials in source, `.env` files, Dockerfile `ENV` or `ARG` lines, Helm values, Terraform state, or image layers.
- Long-lived cloud access keys or service account JSON keys where the platform offers workload identity: OIDC federation for CI jobs, instance or pod identity, SPIFFE identities.
- Kubernetes Secrets with no `EncryptionConfiguration` on the API server, or with `identity` as the first provider. Secrets are stored unencrypted in etcd by default.
- RBAC that grants `get`, `list` or `watch` on `secrets` cluster-wide, or permission to create pods in a namespace, which allows mounting any Secret there.
- Secrets passed as environment variables to processes that spawn children, write crash dumps or expose a debug endpoint that prints the environment.
- No record that a rotation or revocation has ever been run.

## Defensive pattern

Remove the secret where possible. Use workload identity to exchange a short-lived, audience-bound platform token for cloud credentials, and scope the trust policy to the exact repository, branch or service account. Where a secret is unavoidable, issue it from a secret store with a short lease, such as dynamic database credentials unique per workload. In Kubernetes, enable encryption at rest with a KMS provider through `--encryption-provider-config`, restrict Secret access by namespace and name, and sync from an external store with External Secrets Operator or mount with the Secrets Store CSI Driver. Prefer a mounted file on tmpfs over an environment variable: a file can carry file permissions and be re-read after rotation, while an environment variable is inherited by child processes and stays fixed until restart.

Support two valid versions of each secret at once so rotation needs no downtime. When a secret leaks, revoke or rotate it first, then review audit logs for use during the exposure window, and only then purge history with `git filter-repo`. Clones, forks and caches keep the old commits, so purging alone fixes nothing.

## Verification

Run a secret scanner over the full git history and over built image layers. In a test cluster, read a Secret straight from etcd with `etcdctl get /registry/secrets/<namespace>/<name>` and confirm the value is ciphertext with a provider prefix. Run `kubectl auth can-i list secrets --as=system:serviceaccount:<namespace>:<name>` for each workload and expect `no`. Run a rotation drill in staging: rotate one database credential and measure time to full adoption with zero failed requests. Run a revocation drill: revoke a test key and confirm the next call fails and an alert fires.

## Primary references

- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [Kubernetes Secrets](https://kubernetes.io/docs/concepts/configuration/secret/)
- [Kubernetes, Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/)
- [Kubernetes, Good practices for Secrets](https://kubernetes.io/docs/concepts/security/secrets-good-practices/)
- [External Secrets Operator](https://external-secrets.io/latest/)
- [Secrets Store CSI Driver](https://secrets-store-csi-driver.sigs.k8s.io/)
- [GitHub, About security hardening with OpenID Connect](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect)
- [HashiCorp Vault database secrets engine](https://developer.hashicorp.com/vault/docs/secrets/databases)
- [GitHub, Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository)
- [MITRE ATT&CK T1552, Unsecured Credentials](https://attack.mitre.org/techniques/T1552/)
