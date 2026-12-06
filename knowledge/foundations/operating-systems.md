---
id: "foundations-operating-systems"
domain: "foundations"
title: "Processes, protection and policies in the operating system"
source_url: "https://man7.org/linux/man-pages/man7/capabilities.7.html"
source_version: "Linux man-pages capabilities(7) / Linux kernel userspace API documentation / systemd.exec(5)"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-250", "CWE-269", "CWE-732", "CWE-59", "CWE-426"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V13"]
attack_ids: ["T1548.001", "T1574.006", "T1574.007", "T1068"]
related_ids: ["systems-linux-confinement", "systems-windows-token", "containers-container-escape-runtime-hardening", "foundations-computer-architecture"]
---
# Processes, protection and policies in the operating system

## Control objective

The operating system decides what a compromised process can touch. Its identity (UID, capabilities, access token), what it inherits (environment, file descriptors, working directory) and the permissions on files it uses set the blast radius of every application bug. Get these wrong and a web vulnerability becomes root, or a local user becomes administrator. Inventory every service and the account it runs as, setuid and capability-bearing binaries, sudo rules and privileged helpers, paths writable by other users, scheduled jobs, and how child processes are started.

## Architecture and review signals

- Services running as root or `LocalSystem` that need only a port or a directory; containers started with `--privileged`, `CAP_SYS_ADMIN` or host namespaces.
- setuid-root files and file capabilities beyond the distribution baseline; `sudoers` entries with `NOPASSWD` for programs that can start a shell or write arbitrary files, or with wildcard arguments.
- Privilege dropped in the wrong order or unchecked: `setuid()` called before `setgid()` and `setgroups()`, or their return values ignored.
- Inheritance: privileged programs that honour the caller's `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH` or `PYTHONPATH`, or leak descriptors opened without `O_CLOEXEC` into children.
- Privileged code that reads or executes files others can write: scripts, unit files, cron entries, install directories, predictable names in `/tmp`, log directories where a symlink can be planted.
- Secrets in command-line arguments or environment variables, readable through `/proc/<pid>/cmdline`, `/proc/<pid>/environ` or `ps`.
- Network-facing daemons and parsers with no seccomp filter, no `no_new_privs`, and no SELinux or AppArmor profile, or a profile left in permissive or complain mode.

## Defensive pattern

Give each service its own unprivileged account and grant single capabilities such as `CAP_NET_BIND_SERVICE` instead of root. In systemd units set `User=`, `NoNewPrivileges=yes`, an empty or minimal `CapabilityBoundingSet=`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=` and `SystemCallFilter=@system-service`. Keep mandatory access control in enforcing mode.

In privileged helpers, start with a clean environment, call programs by absolute path, close inherited descriptors, drop supplementary groups, then the GID, then the UID, and confirm the privilege cannot be regained. Create temporary files with `mkstemp` or `O_TMPFILE` in a private directory and keep `fs.protected_symlinks=1` and `fs.protected_hardlinks=1`. Pass secrets through files with mode 0600 or a credential store, never through `argv`.

## Verification

On a test host, list `find / -xdev -perm -4000 -type f` and `getcap -r / 2>/dev/null` and compare with an approved baseline. Run `systemd-analyze security <unit>` for each service and track the exposure score. Read `grep -E 'CapEff|NoNewPrivs|Seccomp' /proc/<pid>/status` and expect `NoNewPrivs: 1` and `Seccomp: 2` for sandboxed daemons. Find world-writable directories without the sticky bit using `find / -xdev -type d -perm -0002 ! -perm -1000`. Review `sudo -l -U <account>`. As the service account, try to modify the service's own binary, unit file and configuration; each attempt should be denied.

## Primary references

- [capabilities(7) Linux manual page](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [Linux kernel: Seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [Linux kernel: No New Privileges flag](https://docs.kernel.org/userspace-api/no_new_privs.html)
- [systemd.exec: execution environment configuration](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [Linux kernel: sysctl documentation for /proc/sys/fs](https://docs.kernel.org/admin-guide/sysctl/fs.html)
- [CWE-250: Execution with Unnecessary Privileges](https://cwe.mitre.org/data/definitions/250.html)
