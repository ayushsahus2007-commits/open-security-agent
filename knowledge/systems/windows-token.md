---
id: "systems-windows-token"
domain: "systems"
title: "Windows access tokens, service privileges, integrity levels and UAC boundaries"
source_url: "https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens"
source_version: "Microsoft Learn: Access Tokens, Mandatory Integrity Control, Privilege Constants, UAC, Administrator protection / MSRC Windows Security Servicing Criteria / ATT&CK v19"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-250", "CWE-266"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8", "V13"]
attack_ids: ["T1134", "T1134.001", "T1134.002", "T1548.002"]
related_ids: ["identity-effective-privilege-evidence", "identity-ad-privilege-graph", "foundations-operating-systems"]
---
# Windows access tokens, service privileges, integrity levels and UAC boundaries

## Control objective

Every Windows process and thread acts through an access token that carries the user SID, group SIDs, privileges, an integrity level and, for threads, an optional impersonation token. Escalation happens when a low-privileged identity holds a privilege that converts into SYSTEM, when a service impersonates a client it should not trust, or when a design relies on User Account Control (UAC) as if it were a security boundary. Inventory services and their logon accounts, scheduled tasks, privileges granted through User Rights Assignment, and any code that calls `ImpersonateNamedPipeClient`, `ImpersonateLoggedOnUser`, `DuplicateTokenEx` or `CreateProcessAsUser`.

## Architecture and review signals

- Service accounts, IIS application pools and SQL Server accounts hold `SeImpersonatePrivilege` by default. Code execution in such a process is usually equivalent to SYSTEM, because the process can impersonate any privileged client it induces to connect to it.
- `SeDebugPrivilege` granted to non-administrators or held by long-running agents: it allows opening any process, including LSASS.
- `SeBackupPrivilege`, `SeRestorePrivilege`, `SeTakeOwnershipPrivilege`, `SeLoadDriverPrivilege`, `SeAssignPrimaryTokenPrivilege` and `SeTcbPrivilege` assigned outside the built-in defaults. Each bypasses ACLs or loads kernel code.
- Services running as `LocalSystem` that only need network access, and service binaries, directories or registry keys writable by standard users.
- Named pipe and RPC servers that impersonate callers without restricting the impersonation level or checking the client identity first.
- Security designs that treat an administrator's filtered medium-integrity token as unable to reach high integrity. ATT&CK T1548.002 documents UAC bypasses through auto-elevating components for members of Administrators; check the MSRC servicing criteria before relying on any feature as a security boundary.

## Defensive pattern

Run services under virtual accounts or group Managed Service Accounts, not `LocalSystem`, and restrict each service's privilege set with `sc.exe privs <service> <list>` so unused privileges are removed from its token at start. Keep administrators' daily work in standard accounts; on Windows 11 builds that support it, enable Administrator protection, which issues a just-in-time admin token from a hidden, profile-separated system-managed account after Windows Hello authorization.

In code, pipe clients should pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, and servers should check impersonation return values and call `RevertToSelf` on every path. Review User Rights Assignment in Group Policy and remove debug, backup and driver-load rights from non-administrative groups. Enable Credential Guard and LSA protection so that `SeDebugPrivilege` alone does not expose credentials.

## Verification

In a test machine, run `whoami /all` in the context of each service account and record privileges and the `Mandatory Label` group (Low `S-1-16-4096`, Medium `S-1-16-8192`, High `S-1-16-12288`, System `S-1-16-16384`). Run `sc.exe qprivs <service>` and compare with the documented need. Use Sysinternals `accesschk.exe -uwcqv "Authenticated Users" *` to list services modifiable by standard users; expect none. Confirm audit events 4672 (special privileges assigned to new logon) and 4673 (privileged service called) reach the SIEM for a test logon.

## Primary references

- [Access Tokens, Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [Mandatory Integrity Control, Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control)
- [Privilege Constants, Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants)
- [How User Account Control works, Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [Administrator protection, Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/)
- [Microsoft Security Servicing Criteria for Windows](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria)
- [MITRE ATT&CK T1134 Access Token Manipulation](https://attack.mitre.org/techniques/T1134/)
