---
id: "offensive-lateral-movement-pivoting"
domain: "offensive"
title: "Lateral movement, pivoting and network segmentation"
source_url: "https://attack.mitre.org/tactics/TA0008/"
source_version: "MITRE ATT&CK v20.1 (October 2026) / NIST SP 800-207 Zero Trust / CIS Benchmarks"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-269", "CWE-306", "CWE-923"]
owasp_ids: ["A01:2025", "A02:2025"]
asvs_chapters: ["V8"]
attack_ids: ["T1021", "T1021.001", "T1021.002", "T1021.006", "T1550", "T1550.002", "T1550.003", "T1570", "T1210"]
related_ids: ["offensive-privilege-escalation", "offensive-active-directory-attack-paths", "offensive-credential-access-password-attacks", "networking-dns-segmentation", "detection-soc-telemetry-evidence"]
---
# Lateral movement, pivoting and network segmentation

## Control objective

Lateral movement (ATT&CK TA0008) is how one compromised host becomes many. It rides legitimate remote-access protocols with stolen credentials or tickets (Remote Services T1021 and its RDP, SMB and WinRM sub-techniques), reuses authentication material instead of a password (pass-the-hash and pass-the-ticket, T1550.002/.003), exploits a reachable service directly (T1210), and copies tooling between hosts (T1570). The single largest control on blast radius is segmentation: whether a workstation can even reach another workstation or a crown-jewel server. A test measures reachability and credential reuse; the defence is least-privilege network and identity so a foothold stays contained.

## Architecture and review signals

- Flat networks where workstations reach each other and reach management planes directly over SMB, RDP and WinRM (T1021.001/.002/.006). East-west traffic is the enabler.
- Shared local administrator credentials across hosts, so one recovered hash unlocks many (pass-the-hash, T1550.002).
- Over-privileged service and domain accounts usable from any host, and cached credentials of privileged users left on ordinary workstations.
- Reachable, unpatched internal services exploitable without credentials (T1210).
- No egress control, so tool transfer (T1570) and command-and-control blend into normal outbound traffic.

## Defensive pattern

Segment east-west, not only north-south: deny workstation-to-workstation traffic, isolate management interfaces into a separate plane reachable only from privileged-access workstations, and gate access on identity per NIST SP 800-207 zero-trust principles. Make local administrator credentials unique per host (LAPS) so one hash does not travel. Enforce SMB and LDAP signing and prefer Kerberos; constrain where privileged accounts can log on with authentication policy silos and tiered administration. Patch reachable internal services. Control egress and inspect it so tool transfer and C2 stand out.

## Verification

With authorization and inside the agreed scope, test reachability between representative segments and confirm that denied flows are actually blocked, not merely undocumented. Demonstrate credential-reuse resistance: a recovered local-admin hash should not authenticate to a second host. Keep evidence to the reachable path and the authentication result, not a destructive action on the far host. Lateral movement is a rich detection test — confirm the expected alerts for anomalous SMB/RDP/WinRM and for authentication from unusual sources (see the SOC-telemetry and detection-contract notes). Re-test segmentation after remediation.

## Primary references

- [MITRE ATT&CK, Lateral Movement (TA0008)](https://attack.mitre.org/tactics/TA0008/)
- [MITRE ATT&CK T1021, Remote Services](https://attack.mitre.org/techniques/T1021/)
- [MITRE ATT&CK T1550, Use Alternate Authentication Material](https://attack.mitre.org/techniques/T1550/)
- [NIST SP 800-207, Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [MITRE CWE-923: Improper Restriction of Communication Channel to Intended Endpoints](https://cwe.mitre.org/data/definitions/923.html)
