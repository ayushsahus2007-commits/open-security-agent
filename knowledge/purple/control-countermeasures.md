---
id: "purple-control-countermeasures"
domain: "purple"
title: "ATT&CK and D3FEND mapping for control engineering"
source_url: "https://d3fend.mitre.org/"
source_version: "MITRE D3FEND 1.6.0 / MITRE ATT&CK v19.2 / CTID Mappings Explorer"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-693", "CWE-778"]
owasp_ids: ["A06:2025", "A09:2025"]
asvs_chapters: ["V15", "V16"]
attack_ids: ["T1003.001", "T1059.001", "T1053.005", "T1021.002", "T1078"]
related_ids: ["purple-roe-metrics", "detection-detection-contract", "detection-edr-response", "research-threat-modeling-architecture-review"]
---
# ATT&CK and D3FEND mapping for control engineering

## Control objective

ATT&CK describes what adversaries do; D3FEND describes what defenders can do and links the two through the digital artifacts both touch (a process, a scheduled job, a user account, network traffic). Coverage claims fail when a parent technique is marked covered because one rule exists, when a product name stands in for a control, or when the mapping uses IDs from an old ATT&CK release. The cost is false assurance while real gaps stay open. Inventory the techniques that matter for the environment, the controls claimed for each, the evidence behind each claim, and the framework versions used.

## Architecture and review signals

- Mappings at tactic or parent-technique level. `T1059.001` (PowerShell) names a testable behaviour; `T1059` does not.
- Technique IDs with no ATT&CK version. In ATT&CK v19, `T1562.001` redirects to `T1685` (Disable or Modify Tools) and `T1070.001` to `T1685.005` (Clear Windows Event Logs).
- One control type per technique. D3FEND groups options under the tactics Model, Harden, Detect, Isolate, Deceive, Evict and Restore.
- Coverage marked from vendor documentation or from rule titles, with no test result, date or environment.
- Countermeasures that do not act on the artifact the technique uses. For `T1003.001` (LSASS Memory) the artifact is the LSASS process, so a hash block of one tool is not coverage.
- No record of which hosts or segments a control applies to.

## Defensive pattern

Start from the technique, find the artifact, then choose countermeasures per D3FEND tactic and tie each to a deployed control and a test. Examples from current D3FEND mappings and ATT&CK mitigations:

- `T1003.001` LSASS Memory: isolate with Hardware-based Process Isolation (`D3-HBPI`, for example Credential Guard) and `M1025` Privileged Process Integrity; detect with Process Spawn Analysis (`D3-PSA`) and Process Lineage Analysis (`D3-PLA`).
- `T1059.001` PowerShell: isolate with Executable Allowlisting (`D3-EAL`) and `M1045` Code Signing; detect from script block logging.
- `T1053.005` Scheduled Task: detect with Scheduled Job Analysis (`D3-SJA`) and apply `M1047` Audit.
- `T1021.002` SMB/Windows Admin Shares: isolate with Network Traffic Filtering (`D3-NTF`) between workstations; detect with Connection Attempt Analysis (`D3-CAA`).
- `T1078` Valid Accounts: detect with Domain Account Monitoring (`D3-DAM`); isolate with User Account Permissions (`D3-UAP`).

Store the mapping as data (technique ID, ATT&CK version, D3FEND ID, control, scope, owner, last test result) so it can be diffed when either framework updates. Record each gap with an owner.

## Verification

For each mapped technique, run an agreed benign test in a lab and record the result per control: blocked, alerted, logged only, or nothing. Confirm that every ID resolves on attack.mitre.org without a redirect and that every D3FEND ID resolves on d3fend.mitre.org. Query the D3FEND API for a technique, for example `https://d3fend.mitre.org/api/offensive-technique/attack/T1003.001.json`, and compare the result with the stored mapping. Recompute coverage counting only entries with a passing test in the last review period.

## Primary references

- [MITRE D3FEND](https://d3fend.mitre.org/)
- [D3FEND technique: Process Spawn Analysis](https://d3fend.mitre.org/technique/d3f:ProcessSpawnAnalysis/)
- [MITRE ATT&CK enterprise mitigations](https://attack.mitre.org/mitigations/enterprise/)
- [MITRE ATT&CK T1003.001 OS Credential Dumping: LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [MITRE ATT&CK version history](https://attack.mitre.org/resources/versions/)
- [CTID Mappings Explorer](https://center-for-threat-informed-defense.github.io/mappings-explorer/)
