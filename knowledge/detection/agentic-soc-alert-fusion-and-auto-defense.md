---
id: "detection-agentic-soc-alert-fusion-and-auto-defense"
domain: "detection"
title: "Agentic SOC triage: OCSF alert fusion, hash-chained ledgers and human-gated containment"
source_url: "https://schema.ocsf.io/"
source_version: "OCSF 1.x / Sigma 2.0 / NIST SP 800-61r3 (2025)"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778", "CWE-223", "CWE-862", "CWE-354"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1562", "T1070"]
related_ids: ["detection-soc-telemetry-evidence", "detection-sigma-quality", "detection-sigma-logsource-validation", "detection-edr-response"]
---
# Agentic SOC triage: OCSF alert fusion, hash-chained ledgers and human-gated containment

## Control objective

Modern SOC pipelines ingest heterogeneous alerts from host IDS (Wazuh), network IDS (Suricata), cloud audit logs, and EDR telemetry. Feeding raw, uncorrelated alerts directly into an autonomous LLM triage loop causes alert fatigue, context-window saturation, and unsafe automated containment triggered by prompt-injected log fields. Reliable agentic SOC workflows normalize telemetry to a common schema (such as OCSF), fuse related alerts by window and hashed entity spread into bounded cases, record every investigation step in a hash-chained ledger anchored to an external head digest, and require explicit human approval before executing destructive containment actions.

## Architecture and review signals

- Independent alert triage per event with no time-window or entity-key correlation, flooding analysts with duplicate tickets for the same host or account incident.
- Raw log fields (user agents, DNS names, command lines, HTTP headers) concatenated directly into agent prompts without delimiting untrusted telemetry, allowing an attacker to inject instructions that dismiss alerts or isolate production hosts.
- Autonomous containment hooks (host isolation, IAM key revocation, firewall blocking, pod termination) executed without a human approval token or staleness check on the underlying evidence.
- Mutable or unlinked investigation logs where an agent or compromised worker can silently rewrite prior triage decisions without breaking an audit chain.
- Unvalidated Sigma detection rules pushed to production SIEMs with dangling selection references, missing `logsource`, undocumented `falsepositives`, or unbounded `*wildcard*` full-table scans.

## Defensive pattern

Normalize Wazuh, Suricata, and OCSF alert streams offline into domain-separated SHA-256 entity hashes and correlate them into bounded 15-minute cases with target-spread counts (`single-target`, `multi-target`, `wide-spread`) using `python3 -m open_security_agent soc-correlate <format> <file> --scope <dir>`, never reflecting raw hostnames, IPs, or log prose into downstream artifacts. Validate all Sigma rules in CI with `python3 -m open_security_agent sigma-check --scope <rules_dir>` before deployment so `S01`–`S06` gates catch broken conditions, invalid ATT&CK tags, and bare wildcard hazards. Persist every multi-step investigation or response workflow as a hash-chained JSON ledger (`prev_step_sha256` -> `step_sha256`), anchor the head digest externally, and verify chain consistency, head anchoring (`--expected-head`), input freshness, and structured human-approval references for gated actions (`containment`, `active-test`) via `python3 -m open_security_agent verify-workflow <ledger.json> --scope <dir> --expected-head <sha256>`.

## Verification

Run `python3 -m open_security_agent sigma-check --scope <rules_dir>` and confirm zero `review` findings across `S01`–`S06`. Test alert fusion with `python3 -m open_security_agent soc-correlate wazuh alerts.jsonl --scope <dir>` and confirm correlated cases contain hashed entity digests, target spread counts, and zero raw hostnames or IPs. Validate response workflow ledgers with `python3 -m open_security_agent verify-workflow ledger.json --scope <dir> --expected-head <sha256>` and assert `verdict == "head-anchored-consistent"`, verifying that rewritten histories, stale inputs, or invalid approval references fail deterministically.

## Primary references

- [Open Cybersecurity Schema Framework (OCSF)](https://schema.ocsf.io/)
- [Sigma Detection Format Specification](https://sigmahq.io/docs/basics/rules.html)
- [NIST SP 800-61r3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [MITRE CWE-778: Insufficient Logging](https://cwe.mitre.org/data/definitions/778.html)
- [MITRE CWE-354: Improper Validation of Integrity Check Value](https://cwe.mitre.org/data/definitions/354.html)
