---
id: "detection-detection-contract"
domain: "detection"
title: "Detection contract for portable SIEM rules"
source_url: "https://github.com/SigmaHQ/sigma-specification"
source_version: "Sigma Rules Specification v2 / pySigma processing pipelines / OCSF / Elastic Common Schema / MITRE ATT&CK v19"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778", "CWE-223"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1685", "T1685.001", "T1685.005"]
related_ids: ["detection-sigma-quality", "detection-sigma-logsource-validation", "detection-soc-telemetry-evidence", "purple-control-countermeasures"]
---
# Detection contract for portable SIEM rules

## Control objective

A detection rule is portable only when its dependencies are written down: which log source must be collected, which fields must exist with what names and types, how values are normalised, how late events may arrive, and what happens when the source goes silent. When this contract is implicit, a rule converted to another SIEM runs without error and matches nothing, and nobody notices until an incident shows the gap. Inventory every production rule with its log source, required fields, owner and last successful test, and every telemetry source with its health signal.

## Architecture and review signals

- Sigma rules whose `logsource` (`category`, `product`, `service`) has no mapped index, table or data stream in the target backend, or rules converted without a processing pipeline, so Sigma field names such as `CommandLine` or `Image` never match the stored schema.
- Rules that depend on fields the collector does not emit: command-line auditing disabled for Security event 4688, no Sysmon configuration for the event ID used, or DNS query logging off.
- Case, path and encoding assumptions that differ per backend: case sensitivity, backslash escaping, regular expression dialect.
- No detection for missing telemetry. A stopped agent or a cleared event log (ATT&CK T1685 Disable or Modify Tools, T1685.001, T1685.005) produces silence, which no content rule can match.
- ATT&CK tags without a version. In ATT&CK v19 the former T1562.001 redirects to T1685, so coverage reports built on old tags undercount.
- Rules, pipelines and field mappings edited in the SIEM console with no source control or test record, and third-party rules and pipelines imported without review.

## Defensive pattern

Store each detection as code with a contract block beside the logic: the behaviour detected, `logsource`, required fields with example values, the schema mapping (for example ECS or OCSF field names), known false positives, maximum tolerated ingestion delay, `level`, `status`, ATT&CK technique with version, owner and response playbook. Keep conversion reproducible: pin the pySigma backend and pipeline versions and generate backend queries in CI with `sigma convert -t <backend> -p <pipeline>`.

Pair every content rule with a health rule for its source: alert when an expected source, host or field has produced no events for longer than its normal interval, and when parse-failure counts rise. Ship positive and negative test events with each rule and replay them through the real ingestion path.

## Verification

In a test tenant, for each rule: run `sigma check` on the rule file and expect no errors; convert it with the pinned pipeline; ingest a synthetic matching event through the production parser and confirm one alert with the expected fields; ingest a near-miss benign event and confirm none. Then stop the test collector and confirm the health rule fires within its threshold. Rename one required field in the fixture and confirm the test fails.

## Primary references

- [Sigma specification](https://github.com/SigmaHQ/sigma-specification)
- [Sigma rules specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
- [Sigma processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines.html)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [Open Cybersecurity Schema Framework (OCSF)](https://schema.ocsf.io/)
- [Elastic Common Schema reference](https://www.elastic.co/docs/reference/ecs)
- [MITRE ATT&CK T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/)
