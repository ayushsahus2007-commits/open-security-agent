---
id: "identity-ad-privilege-graph"
domain: "identity"
title: "Active Directory, Kerberos and effective privilege graphs"
source_url: "https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model"
source_version: "Microsoft enterprise access model and AD DS security guidance / MITRE ATT&CK Enterprise T1558, T1003.006"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-732"]
owasp_ids: ["A01:2025", "A02:2025", "A07:2025"]
asvs_chapters: []
attack_ids: ["T1558.003", "T1558.004", "T1558", "T1003.006"]
related_ids: ["identity-adcs-federation", "identity-effective-privilege-evidence", "systems-windows-token", "foundations-graphs"]
---
# Active Directory, Kerberos and effective privilege graphs

## Control objective

In Active Directory, a principal's real privilege is the set of objects it can reach through group nesting, access control entries, delegation settings, sessions and Group Policy, not its direct group memberships. An ordinary domain user who can crack one service account password, or who holds `GenericWrite` on one computer object, can often reach Domain Admins in a few steps. Review the directory as a graph and remove every path from non-privileged principals to Tier 0: domain controllers, the `krbtgt` account, privileged groups, `AdminSDHolder`, Group Policy linked to domain controllers, certificate authorities and identity synchronisation servers.

## Architecture and review signals

- Kerberoasting (T1558.003): user accounts with a `servicePrincipalName`. Any authenticated user can request a service ticket encrypted with that account's key and guess the password offline.
- AS-REP roasting (T1558.004): accounts with "Do not require Kerberos preauthentication" (`userAccountControl` flag `DONT_REQ_PREAUTH`), which return crackable material to an unauthenticated request.
- Delegation abuse (T1558): unconstrained delegation (`TRUSTED_FOR_DELEGATION`) on any host other than a domain controller, constrained delegation with protocol transition (`msDS-AllowedToDelegateTo` plus `TRUSTED_TO_AUTH_FOR_DELEGATION`), and resource-based constrained delegation where a low-privileged principal can write `msDS-AllowedToActOnBehalfOfOtherIdentity`. A non-zero `ms-DS-MachineAccountQuota` lets users create the computer account this needs.
- ACL attack paths: `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner`, password reset rights, or write access to `member` or to a GPO, granted to broad groups over privileged objects.
- Replication rights (`DS-Replication-Get-Changes` and `DS-Replication-Get-Changes-All`) on the domain root for non-DC principals, which allow DCSync (T1003.006).
- Tier 0 accounts signing in to workstations or member servers, where their credentials can be taken from memory.

## Defensive pattern

Adopt tiering as in Microsoft's enterprise access model: Tier 0 identities sign in only to Tier 0 systems, from privileged access workstations, enforced with authentication policy silos or logon-right restrictions. Replace service accounts that have passwords with group managed service accounts, whose passwords are long, random and rotated by the domain. For those that remain, set long random passwords and AES-only `msDS-SupportedEncryptionTypes`. Clear `DONT_REQ_PREAUTH`. Remove unconstrained delegation, prefer constrained delegation without protocol transition, mark privileged accounts "Account is sensitive and cannot be delegated" and add them to Protected Users. Set `ms-DS-MachineAccountQuota` to 0. Review ACLs on privileged objects and the domain root, and remove broad write and replication rights.

## Verification

In an owned domain, list the exposure with the ActiveDirectory module: `Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName,msDS-SupportedEncryptionTypes,adminCount`, `Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'`, and `Get-ADObject -Filter 'TrustedForDelegation -eq $true'`. Read `ms-DS-MachineAccountQuota` on the domain object. Collect the graph with BloodHound and query for shortest paths from Domain Users and Authenticated Users to Tier 0, expecting none. For detection, confirm that event 4769 with ticket encryption type `0x17` and event 4768 with pre-authentication type 0 reach the SIEM, and that replication requests from a non-DC source raise an alert.

## Primary references

- [Microsoft, Enterprise access model](https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model)
- [Microsoft, Best practices for securing Active Directory](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory)
- [Microsoft, Kerberos constrained delegation overview](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview)
- [Microsoft, Protected Users security group](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [MITRE ATT&CK T1558.003, Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [MITRE ATT&CK T1558.004, AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/)
- [MITRE ATT&CK T1003.006, DCSync](https://attack.mitre.org/techniques/T1003/006/)
- [BloodHound documentation](https://bloodhound.specterops.io/home)
