---
id: "offensive-privilege-escalation"
domain: "offensive"
title: "Privilege escalation on Linux and Windows"
source_url: "https://attack.mitre.org/tactics/TA0004/"
source_version: "MITRE ATT&CK v20.1 (October 2026) / CIS Benchmarks / NIST SP 800-115"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-250", "CWE-266", "CWE-732"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8", "V13"]
attack_ids: ["T1068", "T1548", "T1134", "T1055", "T1053.005", "T1003.001"]
related_ids: ["systems-windows-token", "offensive-lateral-movement-pivoting", "offensive-active-directory-attack-paths", "identity-effective-privilege-evidence", "detection-edr-response"]
---
# Privilege escalation on Linux and Windows

## Control objective

Privilege escalation (ATT&CK TA0004) turns a foothold into control of a host. The recurring classes are the same across platforms: an exploitable vulnerability in a privileged component (T1068); abuse of an elevation mechanism that works as designed but is misconfigured (T1548 — sudo rules, SUID binaries, UAC, capabilities); manipulation of access tokens and process context (T1134, T1055); and execution or persistence contexts that run with higher privilege (scheduled tasks and services, T1053.005). Credential material harvested from a privileged process such as LSASS (T1003.001) then feeds lateral movement. A test measures how reliably a low-privileged user reaches administrator or root; hardening removes the misconfiguration before an exploit is even needed.

## Architecture and review signals

- Linux: writable entries in a root-owned PATH or in service unit files, permissive sudo rules (NOPASSWD, wildcards, shell-escaping binaries), dangerous SUID/SGID binaries, writable cron and systemd units, and over-broad file capabilities on executables.
- Windows: unquoted service paths, services and scheduled tasks whose binary or directory a standard user can write, weak service permissions, always-install-elevated policy, and token or integrity-level boundaries that are not enforced (see the Windows access-token note).
- Vulnerable privileged software: kernel, drivers, local services and setuid helpers behind on patches (T1068).
- Secrets reachable by a local user: credentials in world-readable files, the memory of privileged processes, and unprotected credential stores.
- Containers that can escalate to the host through a privileged flag, a mounted runtime socket, or a host-path mount (cross-reference the container confinement notes).

## Defensive pattern

Patch privileged and kernel-level components promptly. Remove unnecessary SUID/SGID bits and capabilities, scope sudo to specific commands with no shell escapes, and quote and lock down service paths and their directories so a standard user cannot replace the binary. Enforce token integrity and least privilege; separate administrative accounts from daily-use ones and protect LSASS with Credential Guard and protected-process controls (D3FEND Hardware-based Process Isolation). Run applications as unprivileged service accounts and keep secrets in a managed store. Harden containers: no privileged flag, no host socket mounts, a read-only root filesystem and a seccomp profile.

## Verification

With authorization, enumerate the host for the signals above and prove escalation only to the extent agreed, capturing the misconfiguration (the writable unit file, the permissive sudo rule) as evidence rather than running a destructive payload. Confirm EDR and audit logging record the escalation attempt — this is a high-value detection test (see the EDR-response note). Map each finding to the control that fails (a CIS Benchmark item, a missing patch, a permission) and re-test after remediation. Record effective-privilege evidence per the effective-privilege-evidence note rather than a screenshot of a root shell alone.

## Primary references

- [MITRE ATT&CK, Privilege Escalation (TA0004)](https://attack.mitre.org/tactics/TA0004/)
- [MITRE ATT&CK T1068, Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/)
- [MITRE ATT&CK T1548, Abuse Elevation Control Mechanism](https://attack.mitre.org/techniques/T1548/)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [MITRE CWE-269: Improper Privilege Management](https://cwe.mitre.org/data/definitions/269.html)
