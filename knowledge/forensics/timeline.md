---
id: "forensics-timeline"
domain: "forensics"
title: "Timelines from disk, memory, and logs"
source_url: "https://csrc.nist.gov/pubs/sp/800/86/final"
source_version: "NIST SP 800-86 (2006) / Plaso (log2timeline) documentation / Volatility 3 documentation / MITRE ATT&CK v19 (T1070.006, T1685.005)"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778", "CWE-223"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1070.006", "T1685.005", "T1070.004"]
related_ids: ["forensics-chain-of-custody", "detection-soc-telemetry-evidence", "detection-edr-response", "governance-evidence-reporting"]
---
# Timelines from disk, memory, and logs

## Control objective

A forensic timeline merges timestamps from file systems, memory, operating system logs, applications, network devices and cloud audit trails into one ordered sequence, so that an investigator can say what happened first. It fails in predictable ways: sources use different time zones and clocks, timestamps are altered or logs cleared, a gap in collection is read as a gap in activity, or an artifact is misread (a file "created" time that is really the copy time). Inventory each time source, its clock reference, time zone, resolution and retention, and the events known to be missing.

## Architecture and review signals

- Mixed time bases in one sheet: local time from one host, UTC from another, FAT timestamps (local time) next to NTFS timestamps (UTC).
- No measurement of clock skew per host. A host without working NTP can be minutes off, which reverses the order of cross-host events.
- NTFS files where `$STANDARD_INFORMATION` times are earlier than `$FILE_NAME` times, or have zeroed sub-second values. This signals Timestomp (ATT&CK T1070.006) but is not proof: installers and archive tools also set timestamps.
- Signs of log tampering or loss: Windows Security event 1102 (audit log cleared), event 4616 (system time changed), gaps in event record numbers, or journald and syslog files that end abruptly (T1685.005, T1070.004).
- Conclusions resting on a single artifact type. Last-access times are often disabled, and Prefetch, Shimcache and Amcache record different things about execution.
- Memory-derived times mixed with disk times without noting that memory covers only the period since boot.

## Defensive pattern

Normalise everything to UTC in ISO 8601 and keep the original value, the source, the artifact type and the parser in separate columns. Record each host's clock offset at acquisition and apply it as a documented correction. Build the timeline with a tool that keeps provenance, such as Plaso's `log2timeline.py` and `psort.py`, and add memory events with the Volatility 3 `timeliner` plugin. Then filter by time window and pivot indicators (a user, a hash, an address).

Corroborate each key event with two independent sources, for example an MFT entry plus a USN journal record. Mark every statement as observed, inferred or unknown, and list collection gaps. Before an incident, synchronise clocks, forward logs to a central store the host administrator cannot edit, and set retention to cover the expected detection delay.

## Verification

Build a fixture in a test VM: create a file, change its timestamps with a benign tool, clear a test event log and change the system clock, at recorded times. Acquire the disk and memory, generate the timeline and check that each planted action appears at the recorded UTC time, that the `$STANDARD_INFORMATION` and `$FILE_NAME` mismatch is flagged, and that events 1102 and 4616 are present. Have a second analyst reproduce one key finding from the original evidence.

## Primary references

- [NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final)
- [Plaso (log2timeline) documentation](https://plaso.readthedocs.io/en/latest/)
- [Volatility 3 timeliner plugin](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.timeliner.html)
- [MITRE ATT&CK T1070.006 Indicator Removal: Timestomp](https://attack.mitre.org/techniques/T1070/006/)
- [Windows Security event 4616: The system time was changed](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [Windows Security event 1102: The audit log was cleared](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
