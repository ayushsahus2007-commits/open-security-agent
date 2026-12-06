---
id: "containers-container-escape-runtime-hardening"
domain: "containers"
title: "Container escape and runtime hardening"
source_url: "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
source_version: "Kubernetes Pod Security Standards (v1.36 docs) / runc and containerd security advisories / NIST SP 800-190"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-250", "CWE-269", "CWE-668"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V13"]
attack_ids: ["T1611", "T1610"]
related_ids: ["containers-oci-k8s", "containers-network-rbac", "systems-linux-confinement", "cloud-iam-privilege-escalation-paths"]
---
# Container escape and runtime hardening

## Control objective

A container shares the host kernel, so its isolation is a set of kernel features that configuration can switch off. One privileged pod, one host mount or one unpatched runtime turns code execution in a container into root on the node. Inventory workload manifests, Helm values, Compose files, CI runners, node runtime versions and the admission policy that decides what may be scheduled.

## Architecture and review signals

- `securityContext.privileged: true` or `docker run --privileged`. A privileged container holds all capabilities, sees host devices and always runs with seccomp `Unconfined`.
- `hostPath` volumes, above all `/`, `/etc`, `/proc`, `/sys`, `/var/lib/kubelet` or `/var/run/docker.sock` and `/run/containerd/containerd.sock`. Access to the runtime socket is control of the host.
- Added capabilities: `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`, `CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_BPF`, or no `capabilities.drop: ["ALL"]`.
- `hostPID`, `hostNetwork` or `hostIPC` set to `true`. CVE-2020-15257 in containerd exposed the shim API over an abstract Unix socket to containers that shared the host network namespace.
- `allowPrivilegeEscalation` unset, containers running as UID 0, a writable root filesystem, and no `seccompProfile`.
- runc older than 1.2.8, 1.3.3 or 1.4.0-rc.3, the releases that fix CVE-2025-31133, CVE-2025-52565 and CVE-2025-52881 (mount races and procfs write redirects), or older than 1.1.12, which fixes CVE-2024-21626 (a leaked file descriptor that gave a host working directory).
- Namespaces with no `pod-security.kubernetes.io/enforce` label.

## Defensive pattern

Enforce the `restricted` Pod Security Standard through Pod Security Admission on application namespaces and `baseline` at minimum elsewhere, with exceptions written as named ValidatingAdmissionPolicy rules. The restricted profile requires `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]` with only `NET_BIND_SERVICE` allowed back, a `RuntimeDefault` or `Localhost` seccomp profile, and no host namespaces or `hostPath`. Start the kubelet with `--seccomp-default` (stable since v1.27) so pods without a profile get `RuntimeDefault` instead of `Unconfined`. Set `hostUsers: false` to run pods in a user namespace (stable since v1.36), so root inside the container maps to an unprivileged host UID and many runtime escapes lose their effect.

Patch runc and containerd as part of node image updates. For multi-tenant or untrusted workloads, select a sandboxed runtime through `RuntimeClass`: gVisor (`runsc`) intercepts system calls in user space, and Kata Containers runs each pod in a lightweight virtual machine.

## Verification

In a test cluster, run `kubectl apply --dry-run=server` with a privileged pod, a `hostPath` pod and a `hostPID` pod in an enforced namespace and expect each to be rejected. List exceptions with `kubectl get pods -A -o json | jq '.items[] | select(any(.spec.containers[]; .securityContext.privileged == true)) | .metadata.namespace + "/" + .metadata.name'`. Inside a running test pod, `grep Seccomp /proc/self/status` must show `2`, `capsh --print` must show an empty bounding set, and `cat /proc/self/uid_map` must not map 0 to 0 when user namespaces are on. Run `runc --version` and `containerd --version` on each node image and compare with the fixed releases.

## Primary references

- [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Kubernetes Pod Security Admission](https://kubernetes.io/docs/concepts/security/pod-security-admission/)
- [Kubernetes User Namespaces](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)
- [Kubernetes, Restrict a Container's Syscalls with seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)
- [runc advisory GHSA-xr7r-f8xq-vfvv (CVE-2024-21626)](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)
- [runc advisory GHSA-9493-h29p-rfm2 (CVE-2025-31133)](https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2)
- [runc advisory GHSA-qw9x-cqr3-wc7r (CVE-2025-52565)](https://github.com/opencontainers/runc/security/advisories/GHSA-qw9x-cqr3-wc7r)
- [runc advisory GHSA-cgrx-mc8f-2prm (CVE-2025-52881)](https://github.com/opencontainers/runc/security/advisories/GHSA-cgrx-mc8f-2prm)
- [containerd advisory GHSA-36xw-fx78-c5r4 (CVE-2020-15257)](https://github.com/containerd/containerd/security/advisories/GHSA-36xw-fx78-c5r4)
- [Linux capabilities(7) manual page](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [gVisor documentation](https://gvisor.dev/docs/)
- [NIST SP 800-190, Application Container Security Guide](https://csrc.nist.gov/pubs/sp/800/190/final)
- [MITRE ATT&CK T1611, Escape to Host](https://attack.mitre.org/techniques/T1611/)
