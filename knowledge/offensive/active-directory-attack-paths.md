---
id: "offensive-active-directory-attack-paths"
domain: "offensive"
title: "Active Directory and Entra ID attack paths"
source_url: "https://attack.mitre.org/techniques/T1558/"
source_version: "MITRE ATT&CK v20.1 (October 2026) / Microsoft securing privileged access / attack-path graph concepts"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-732", "CWE-266"]
owasp_ids: ["A01:2025", "A02:2025", "A07:2025"]
asvs_chapters: []
attack_ids: ["T1558", "T1558.001", "T1558.003", "T1558.004", "T1003.006", "T1649", "T1484", "T1484.001", "T1207", "T1482", "T1098", "T1550.003"]
related_ids: ["identity-ad-privilege-graph", "identity-effective-privilege-evidence", "offensive-credential-access-password-attacks", "offensive-lateral-movement-pivoting", "detection-soc-telemetry-evidence"]
---
# Active Directory and Entra ID attack paths

## Control objective

Active Directory is an authorization graph, and most AD compromise is the traversal of a path of misconfigured rights rather than a single exploit. The recurring techniques are ticket abuse (Kerberoasting T1558.003 and AS-REP roasting T1558.004 against weak service and account settings; forged tickets T1558.001; pass-the-ticket T1550.003), replication abuse to pull password material (DCSync T1003.006, rogue domain controller T1207), certificate-service abuse to mint authentication certificates (T1649), and policy or ACL changes that grant control (T1484.001, T1098). A test enumerates the shortest path from a normal user to Domain Admin or a tier-0 asset; the defence is to cut those edges and detect the ones that remain. This note stays at the review and detection level — see the AD privilege-graph note for the structural model.

## Architecture and review signals

- Service accounts with weak passwords and an SPN set, and accounts with Kerberos pre-authentication disabled, which offer offline-crackable tickets (T1558.003/.004).
- Unconstrained or over-broad constrained delegation, and resource-based delegation writable by non-admins, enabling impersonation.
- Dangerous ACLs on users, groups, OUs and GPOs (GenericAll, WriteDACL, GPO edit rights) that let a low-privileged principal grant itself control (T1484.001, T1098) — the edges attack-path graphs surface.
- AD Certificate Services templates that allow a requester-supplied subject or client-auth EKUs for low-privileged enrollers (ESC-class), enabling certificate-based impersonation (T1649).
- Replication rights (DCSync, T1003.006) granted beyond domain controllers, legacy RC4 Kerberos encryption, and no tiering, so tier-0 credentials appear on ordinary hosts.

## Defensive pattern

Use group-managed service accounts or long random passwords for service accounts, require Kerberos pre-authentication, and enforce AES over RC4. Remove unnecessary delegation and lock resource-based delegation to administrators. Audit and remove dangerous ACLs on tier-0 objects and GPOs; apply a tiered administration model with authentication policy silos so tier-0 credentials never land on tier-1 or tier-2 hosts. Harden AD CS templates: no requester-supplied subject for client-auth certificates, manager approval for sensitive templates, and restricted enrollment. Restrict replication rights to domain controllers and monitor for their use. In Entra ID, apply the same thinking to directory roles, application consent and federation trust.

## Verification

With authorization, enumerate the privilege graph and report the shortest paths to tier-0, naming the specific edge that enables each (the ACL, the delegation, the template) and capturing it as evidence rather than executing the full takeover. Confirm detections fire for the high-signal steps: Kerberoasting requests, DCSync from a non-domain-controller, AD CS certificate abuse, and GPO changes (Windows event IDs via the SOC-telemetry note). Re-run the graph after remediation to show the path is cut. Record effective-privilege evidence per the effective-privilege-evidence note.

## Primary references

- [MITRE ATT&CK T1558, Steal or Forge Kerberos Tickets](https://attack.mitre.org/techniques/T1558/)
- [MITRE ATT&CK T1003.006, OS Credential Dumping: DCSync](https://attack.mitre.org/techniques/T1003/006/)
- [MITRE ATT&CK T1649, Steal or Forge Authentication Certificates](https://attack.mitre.org/techniques/T1649/)
- [Microsoft, Securing privileged access and the tiered access model](https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model)
- [MITRE CWE-269: Improper Privilege Management](https://cwe.mitre.org/data/definitions/269.html)
