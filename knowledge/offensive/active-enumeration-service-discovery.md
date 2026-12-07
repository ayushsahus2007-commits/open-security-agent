---
id: "offensive-active-enumeration-service-discovery"
domain: "offensive"
title: "Active enumeration, service discovery and vulnerability validation"
source_url: "https://attack.mitre.org/techniques/T1046/"
source_version: "MITRE ATT&CK v20.1 (October 2026) / NIST SP 800-115 / OWASP WSTG 4.2 / FIRST CVSS v4.0"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-200"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1046", "T1595.002", "T1018", "T1087", "T1069", "T1482", "T1210"]
related_ids: ["offensive-reconnaissance-attack-surface", "offensive-web-application-assessment", "detection-soc-telemetry-evidence", "detection-detection-contract", "offensive-reporting-severity-retest"]
---
# Active enumeration, service discovery and vulnerability validation

## Control objective

Active enumeration touches the target: it maps live hosts and open services (ATT&CK T1046), fingerprints versions, and lists accounts, groups, shares and trusts (T1087, T1069, T1018, T1482). Unlike passive recon it is detectable, so it is both a test step and a test of detection. What separates a professional engagement from a scanner dump is validation: a scanner reports that a version is associated with a CVE; a test confirms the condition is actually present and reachable in this configuration. Unvalidated scanner output inflates severity, wastes remediation effort and erodes trust in the report.

## Architecture and review signals

- A vulnerability-scanner export treated as findings. Version-based matches (T1595.002) are hypotheses until the specific condition is confirmed; back-ported distribution patches and compensating controls routinely make a flagged version safe.
- Enumerable directory services: anonymous LDAP, SMB null sessions, SNMP v1/v2c public community strings, world-readable NFS exports, and RPC endpoints that list users, groups and shares.
- Exposed management and discovery interfaces: the Kubernetes API, Docker or containerd sockets, database listeners, admin consoles and debug endpoints reachable from an untrusted segment.
- Services exploitable remotely because they are unpatched and reachable (T1210); reachability matters as much as the version.
- Credentialed scans run with over-broad accounts, or aggressive checks fired at fragile production systems without a rate and safety agreement.

## Defensive pattern

Segment so that discovery and management interfaces are not reachable from user or internet segments: deny by default and allow only named flows (see the DNS segmentation and Kubernetes RBAC notes). Disable anonymous and legacy enumeration (SMBv1 and null sessions, SNMP v1/v2c public, anonymous LDAP). Patch reachable services on a schedule driven by exposure, not by base score alone. Give scanners least-privilege credentials and record what they can reach. Rate-limit and alert on scanning behaviour so enumeration against production is seen rather than silently absorbed.

## Verification

Confirm each candidate before it becomes a finding: reproduce the condition, show the reachable path, and record proof that does not itself cause harm (a version string, a safe banner, a benign request and response), never a destructive payload. Rank severity with CVSS v4.0 plus environmental reachability and record the full vector string. Normalize scanner exports through the toolkit (`scan` for Checkov, Gitleaks and OSV) and keep confirmed findings separate from merely reported ones. Use the enumeration run to exercise detection: confirm the SOC raises the expected alert for scanning and service discovery against monitored segments, mapped through the detection-contract and Sigma notes.

## Primary references

- [MITRE ATT&CK T1046, Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [MITRE ATT&CK T1210, Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/)
- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)
- [FIRST CVSS v4.0 specification](https://www.first.org/cvss/v4-0/specification-document)
- [MITRE CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
