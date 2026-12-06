---
id: "detection-sigma-quality"
domain: "detection"
title: "Sigma rule quality and SIEM telemetry"
source_url: "https://github.com/SigmaHQ/sigma-specification"
source_version: "Sigma Rules Specification v2 / Sigma correlation rules / sigma-cli / CISA Best Practices for Event Logging and Threat Detection (2024)"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-778", "CWE-223"]
owasp_ids: ["A09:2025"]
asvs_chapters: ["V16"]
attack_ids: ["T1059.001", "T1685", "T1036"]
related_ids: ["detection-detection-contract", "detection-sigma-logsource-validation", "detection-soc-telemetry-evidence", "research-false-positive-rebuttal"]
---
# Sigma rule quality and SIEM telemetry

## Control objective

A Sigma rule is a YAML description of a log pattern that is converted into a query for a specific SIEM. Its value depends on rule quality (does the logic describe the behaviour and little else) and telemetry quality (do the events it needs arrive complete, parsed and on time). A precise rule over missing fields detects nothing, and a broad rule buries analysts in alerts until they stop reading them. Inventory rules by `status` and `level`, alert volumes per rule, and for each log source its host coverage, field completeness and ingestion delay.

## Architecture and review signals

- Rules that match on values the adversary controls cheaply: an exact file name or a full command line with fixed argument order. Renaming a tool (ATT&CK T1036 Masquerading) defeats them. Prefer `OriginalFileName`, parent and child process relations, and argument fragments with `|contains|all`.
- Unanchored `|contains` on short strings, or `|re` patterns where `|endswith` or `|startswith` would do.
- `condition` expressions with unintended scope, such as `1 of them` where filters are included, or filters named without the `filter_` prefix.
- Exclusions that open a bypass: a filter on a user-writable path or on a process name alone.
- `falsepositives` set to `Unknown`, or `level: critical` on rules with `status: experimental`.
- Telemetry gaps behind the rule: PowerShell script block logging (event 4104) off for rules tagged `attack.t1059.001`, process creation events without command line, or event time parsed in the wrong time zone.
- Single-event rules used where the behaviour is a sequence or a count. Sigma correlation rules (`event_count`, `value_count`, `temporal`, `temporal_ordered`) with `group-by` and `timespan` express these.

## Defensive pattern

Review rules like code. Require `title`, `id`, `status`, `description`, `references`, `logsource`, `detection`, `falsepositives`, `level` and ATT&CK `tags` in every rule, and lint in CI with `sigma check`. Promote rules through `experimental`, `test` and `stable` only on a measured true-positive ratio in production. Reserve `critical` for matches that almost certainly indicate an incident. Tune by narrowing the selection before adding filters, and document every filter with a reason.

Measure telemetry: percentage of assets reporting each required source, percentage of events with each required field populated, ingestion delay and parser failure rate. Feed analyst dispositions back to rule owners, and retire rules that produce no true positives over a review period.

## Verification

In a test environment, run `sigma check <rules-dir>` and convert with the production pipeline, for example `sigma convert -t splunk -p sysmon <rule>`. For each rule, replay three synthetic events through the real parser: a match, a benign near-miss that a filter should exclude, and a renamed-binary variant. Query the SIEM for the share of recent events where each required field is empty, and compare event time with index time to measure delay. Run the rule over historical data and record the hit count before enabling alerting.

## Primary references

- [Sigma specification](https://github.com/SigmaHQ/sigma-specification)
- [Sigma rules: basics](https://sigmahq.io/docs/basics/rules.html)
- [Sigma detection modifiers](https://sigmahq.io/docs/basics/modifiers.html)
- [Sigma correlations](https://sigmahq.io/docs/meta/correlations.html)
- [sigma-cli](https://github.com/SigmaHQ/sigma-cli)
- [CISA Best Practices for Event Logging and Threat Detection](https://www.cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection)
- [Sysmon, Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
