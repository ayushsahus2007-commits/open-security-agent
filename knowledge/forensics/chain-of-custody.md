---
id: "forensics-chain-of-custody"
domain: "forensics"
title: "Chain of custody, integrity and forensic derivatives"
source_url: "https://csrc.nist.gov/pubs/sp/800/86/final"
source_version: "NIST SP 800-86 (2006) / RFC 3227 (2002) / NISTIR 8387 (2022) / NIST SP 800-201 (2024) / NIST CFTT"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-345", "CWE-354"]
owasp_ids: ["A08:2025", "A09:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1070", "T1070.004", "T1685.005"]
related_ids: ["forensics-timeline", "governance-evidence-reporting", "detection-edr-response", "detection-ransomware-resilience-incident-response"]
---
# Chain of custody, integrity and forensic derivatives

## Control objective

Evidence is useful only if someone else can confirm that it is what the examiner says it is and that it has not changed since collection. Chain of custody is the dated record of everyone who held an item; integrity is the cryptographic proof that its content is unchanged. When either is missing, findings can be challenged in legal or regulatory proceedings, and the team cannot tell original evidence from a working copy. Inventory the evidence sources in scope (disks, memory, cloud snapshots, SaaS and identity logs), the evidence store, who can write to it, and the acquisition tools and versions.

## Architecture and review signals

- Evidence items without an acquisition record: no collector name, UTC time, source identifier (serial number, instance ID), tool version or hash computed at acquisition.
- Analysis performed on the original medium or on the only copy. No write blocker used when imaging physical media.
- Custody evidence gaps: transfers between people or locations with no log entry, or evidence kept on an analyst laptop or a general file share.
- Volatile data lost because a system was powered off before memory and network state were captured. RFC 3227 orders collection from most to least volatile: memory and running state first, then disk, then archival media.
- Cloud evidence left in the compromised account where the intruder still has access, or log sources with retention shorter than the investigation.
- Derivatives (extracted files, timelines, filtered logs) with no parent item hash or producing command.

## Defensive pattern

Give every item a unique ID and open a custody record at collection: what, where from, who, when in UTC, how, and the SHA-256 of the result. Acquire with tested tools (NIST's Computer Forensics Tool Testing program publishes results). Store the original in write-once storage, for example object storage with a retention lock in a separate account with access logging. Analyse only a verified working copy, and record every transfer with both parties, the time and a re-verified hash.

Treat derivatives as new items linked to their parent: parent ID and hash, tool version, exact command and output hash. For cloud sources, export the provider's audit log of the acquisition and copy snapshots to an isolated forensic account (see NIST SP 800-201). Collect only what the authorisation covers and record the legal basis with the case.

## Verification

In a test environment, acquire a fixture disk image twice with the standard procedure and confirm identical SHA-256 values (`sha256sum` or `Get-FileHash`). Flip one byte in a copy and confirm verification fails. Regenerate one derivative from its original with the recorded command and compare hashes. Try to modify an item in the evidence store with an analyst role and expect denial plus an access log entry. Check that no custody record has a time gap between holders.

## Primary references

- [NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final)
- [RFC 3227, Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227)
- [NISTIR 8387, Digital Evidence Preservation: Considerations for Evidence Handlers](https://www.nist.gov/publications/digital-evidence-preservation-considerations-evidence-handlers)
- [NIST SP 800-201, NIST Cloud Computing Forensic Reference Architecture](https://csrc.nist.gov/pubs/sp/800/201/final)
- [NIST Computer Forensics Tool Testing Program (CFTT)](https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt)
