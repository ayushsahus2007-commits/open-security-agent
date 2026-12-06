---
id: "detection-edr-response"
domain: "detection"
title: "Triage, containment, recovery and EDR coverage"
source_url: "https://csrc.nist.gov/pubs/sp/800/61/r3/final"
source_version: "NIST SP 800-61 Rev. 3 (April 2025) / NIST CSF 2.0 / CISA incident response playbooks / MITRE ATT&CK v19"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778", "CWE-693"]
owasp_ids: ["A09:2025", "A10:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1685", "T1078", "T1486", "T1490"]
related_ids: ["detection-ransomware-resilience-incident-response", "detection-soc-telemetry-evidence", "forensics-chain-of-custody", "forensics-timeline"]
---
# Triage, containment, recovery and EDR coverage

## Control objective

Endpoint detection and response (EDR) supplies host telemetry plus response actions such as network isolation. Incident handling fails when coverage is assumed: unmanaged hosts have no sensor, an intruder with administrator rights disables the agent, containment destroys evidence or takes down a critical service, or recovery restores a system that is still compromised. NIST SP 800-61 Rev. 3 replaces the older four-phase lifecycle with a profile of CSF 2.0: Govern, Identify and Protect cover preparation, Detect, Respond and Recover cover the incident, and lessons feed back through Improvement. Inventory assets against sensor deployment, health and policy mode, response permissions, and systems where automated containment is not allowed.

## Architecture and review signals

- Coverage gaps: domain controllers, hypervisors, network appliances, build agents or cloud workloads without a sensor or a compensating log source.
- Sensors in audit or detect-only mode, tamper protection off, or broad path and process exclusions. Agent tampering maps to ATT&CK T1685 Disable or Modify Tools.
- No alert when a sensor stops reporting, and no reconciliation between the asset inventory and the EDR console.
- Triage that closes alerts per host without scoping: no search for the same hash, account or destination on other hosts and in identity logs (Valid Accounts, T1078).
- Containment actions with no documented authority and no evidence capture before reimaging.
- Recovery from backups that the same credentials could reach and alter (Data Encrypted for Impact, T1486; Inhibit System Recovery, T1490), or restoration without resetting credentials and removing persistence.

## Defensive pattern

Follow the CSF 2.0 outcomes that SP 800-61 Rev. 3 profiles. For Detect (DE.CM, DE.AE): continuous monitoring with sensor health as a signal, and correlation of endpoint, identity and network events. For Respond (RS.MA, RS.AN, RS.CO, RS.MI): triage by asset criticality, establish scope and root cause, preserve volatile evidence before disruptive actions, communicate through agreed channels, then contain and eradicate. For Recover (RC.RP): restore from verified, isolated backups and confirm integrity before reconnecting.

Prefer reversible containment first (host network isolation that keeps the EDR channel open, account disablement, session and token revocation) and record who approved each action and when. Contain all known footholds together where possible. Write playbooks per incident type with owners, exercise them, and feed lessons into detection content and hardening.

## Verification

In a test environment, compare the asset inventory with the EDR device list and report the unmanaged percentage. Stop the sensor service on a test host with local administrator rights: tamper protection should block the attempt and raise an alert. Run a benign detection test such as the EICAR file and measure time from event to alert. Isolate a test host and confirm that only the EDR channel remains, and that release works. Restore a test system from backup and verify it against a known-good hash manifest.

## Primary references

- [NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [CISA Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks)
- [MITRE ATT&CK T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/)
- [CISA Guidance for SIEM and SOAR Implementation](https://www.cisa.gov/resources-tools/resources/guidance-siem-and-soar-implementation)
