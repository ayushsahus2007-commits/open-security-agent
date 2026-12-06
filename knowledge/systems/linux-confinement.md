---
id: "systems-linux-confinement"
domain: "systems"
title: "Linux services and isolation: namespaces, cgroups, capabilities, seccomp and LSMs"
source_url: "https://man7.org/linux/man-pages/man7/capabilities.7.html"
source_version: "Linux man-pages namespaces(7), user_namespaces(7), capabilities(7) / kernel docs: seccomp filter, cgroup v2 / systemd.exec(5)"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-250", "CWE-269", "CWE-732"]
owasp_ids: ["A02:2025", "A06:2025"]
asvs_chapters: ["V13", "V15"]
attack_ids: ["T1611", "T1068", "T1548.001"]
related_ids: ["containers-container-escape-runtime-hardening", "containers-oci-k8s", "foundations-operating-systems"]
---
# Linux services and isolation: namespaces, cgroups, capabilities, seccomp and LSMs

## Control objective

Linux has no single sandbox primitive. A service or container is confined by the composition of namespaces (what it can see), cgroups (what it can consume), capabilities (which root powers it holds), seccomp (which system calls it can make) and a Linux Security Module such as AppArmor or SELinux (which objects it can touch). Removing one layer often voids the others: a process with `CAP_SYS_ADMIN` and no seccomp filter can mount filesystems and reach the host. Inventory every systemd unit, container spec and setuid or file-capability binary, and record the effective state of each layer for the running process.

## Architecture and review signals

- Containers started with `--privileged`, `--cap-add=SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `NET_ADMIN` or `DAC_READ_SEARCH`, or with `--security-opt seccomp=unconfined` or `apparmor=unconfined`.
- Shared host namespaces: `--pid=host`, `--net=host`, `--ipc=host`, `hostPID: true`, or a bind mount of `/`, `/proc`, `/sys` or the container runtime socket.
- Services running as UID 0 without `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `SystemCallFilter=` or `ProtectSystem=` in the unit file.
- Unprivileged user namespaces enabled on hosts that do not need them. Inside a user namespace a process holds a full capability set over that namespace, which exposes kernel code paths otherwise reserved for root. Check `user.max_user_namespaces` and, on Debian and Ubuntu, `kernel.unprivileged_userns_clone` and `kernel.apparmor_restrict_unprivileged_userns`.
- Setuid binaries and file capabilities (`getcap -r /`) reachable from the confined process, and writable paths that privileged units execute.
- cgroup v2 limits absent: no `memory.max`, `pids.max` or `cpu.max`, so one workload can exhaust the node.
- AppArmor profiles in complain mode or SELinux in permissive mode, or processes running in `unconfined` or `unconfined_t`.

## Defensive pattern

Run as a non-root user, drop all capabilities and add back only the ones measured as needed, set `no_new_privs`, keep the runtime default seccomp profile or a tighter allowlist, and keep an enforcing LSM profile. For systemd services use `User=`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=` (empty when possible), `AmbientCapabilities=` only for specific needs such as `CAP_NET_BIND_SERVICE`, `SystemCallFilter=@system-service`, `ProtectSystem=strict`, `PrivateTmp=yes`, `PrivateDevices=yes` and `RestrictNamespaces=yes`. For containers use a read-only root filesystem, `--cap-drop=ALL`, `--security-opt no-new-privileges`, user namespace remapping or rootless mode, and explicit memory and PID limits. User namespaces let runtimes sandbox without root but widen kernel attack surface, so allow them per application where the distribution supports it, not globally.

## Verification

On a test host, read the live state of the target PID: `grep -E 'CapEff|CapBnd|NoNewPrivs|Seccomp' /proc/<pid>/status` (expect `NoNewPrivs: 1`, `Seccomp: 2` for filter mode, and a `CapEff` mask that `capsh --decode=<mask>` shows as minimal), `lsns -p <pid>` for namespace membership, `cat /proc/<pid>/attr/current` or `ps -eZ` for the LSM label, and `cat /proc/<pid>/cgroup` followed by the `memory.max` and `pids.max` files of that cgroup. Run `systemd-analyze security <unit>`. A negative test inside the container, such as `mount -t tmpfs none /mnt` or `unshare -U`, must fail with `EPERM`.

## Primary references

- [capabilities(7), Linux manual page](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [namespaces(7), Linux manual page](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [user_namespaces(7), Linux manual page](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
- [Seccomp BPF, Linux kernel documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [Control Group v2, Linux kernel documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [systemd.exec(5), sandboxing options](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
