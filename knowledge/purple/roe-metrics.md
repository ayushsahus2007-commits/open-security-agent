---
id: "purple-roe-metrics"
domain: "purple"
title: "Purple Team, rules of engagement and telemetry contract"
source_url: "https://csrc.nist.gov/pubs/sp/800/115/final"
source_version: "NIST SP 800-115 (2008) / MITRE ATT&CK v19.2 / Atomic Red Team / MITRE Caldera / TIBER-EU"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1059.001", "T1053.005", "T1003.001", "T1021.002"]
related_ids: ["purple-control-countermeasures", "detection-detection-contract", "detection-soc-telemetry-evidence", "governance-evidence-reporting"]
---
# Purple Team, rules of engagement and telemetry contract

## Control objective

A purple team exercise runs known adversary behaviours with defenders watching, to measure whether each is prevented, detected or at least logged. Without written rules of engagement (RoE), a test touches a system nobody authorised, or a real alert is dismissed as exercise noise. Without a telemetry contract agreed beforehand, results cannot be compared: "detected" means an alert for one person and a raw log line for another. Inventory the systems and identities in scope, who can authorise and stop the exercise, the techniques selected with their ATT&CK version, and the log sources expected to record each.

## Architecture and review signals

- RoE missing any of: written authorisation from the system owner, scope by host, account and network range, explicit exclusions, test window, source addresses, permitted tools, emergency contacts and a stop condition.
- Third-party or cloud assets in scope without the provider's testing policy checked, or real user credentials used where test accounts would do.
- Test cases named by tactic only. Use sub-technique IDs with the procedure: `T1059.001` PowerShell with an encoded command, `T1053.005` Scheduled Task creation, `T1021.002` SMB/Windows Admin Shares between two test hosts, `T1003.001` LSASS Memory access on a lab host holding only test credentials.
- No deconfliction channel with the SOC, and no log of exact execution times.
- No cleanup plan: scheduled tasks, accounts and files left behind.
- Detections tuned during the exercise to the test tool's default strings instead of the behaviour.

## Defensive pattern

Write the RoE first and have the system owner and the SOC lead sign it. NIST SP 800-115 Appendix B provides a template. Choose techniques from relevant threat intelligence and pin the ATT&CK version, because IDs change between releases. For each test case, record the expected telemetry in advance: data source, event ID, key field values and expected alert name.

Execute one technique at a time with a repeatable tool such as Atomic Red Team or Caldera, log start and end times in UTC, and score each case on a fixed scale: `none` (no trace), `logged` (event present, no alert), `alerted` (alert raised), `prevented` (blocked, with an alert). Track time from execution to alert. Report coverage per technique and per data source, not as one percentage. Turn every `none` and `logged` result into a tracked action, then retest with a variation of the procedure.

## Verification

Before the exercise, run each test with its prerequisite check in a lab clone, for example `Invoke-AtomicTest T1053.005 -CheckPrereqs`, then the test, then `Invoke-AtomicTest T1053.005 -Cleanup`, and confirm the host returns to baseline. Run a negative control, a benign administrative action similar to the test, and confirm it does not alert. Check that every executed case has matching entries in the execution log, the SIEM and the scoring sheet. Afterwards, search for the test artifacts to confirm cleanup.

## Primary references

- [NIST SP 800-115, Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- [MITRE ATT&CK data and tools](https://attack.mitre.org/resources/attack-data-and-tools/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [MITRE Caldera](https://caldera.mitre.org/)
- [TIBER-EU framework, European Central Bank](https://www.ecb.europa.eu/paym/cyber-resilience/tiber-eu/html/index.en.html)
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
