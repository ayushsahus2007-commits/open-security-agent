# Sigma, SIEM and telemetry quality

## Technical overview and architecture

 Sensors send events to the collector, which normalizes and delivers to the detection mechanism. Sigma formalizes selection, condition and parts of the contract; conversion materializes specific query.

## Prerequisites

Logsource inventory, real fields, transformations, timezone, backend versions, retention and legitimate event features.

## Invariants and trust boundaries

Fields and types need to match logsource. Null, missing field and empty string deserve separate tests. Event and ingestion timestamp have different roles.

## Failure classes, evidence, and false positives

Delay, duplicity, inconsistent parser and legitimate administrative process generate misleading alerts. Backend change changes query equivalence.

## Authorized assessment and evidence interpretation

Test rule with positive, negative, duplicated and delayed synthetic events. Compare converted query and conceptual predicate. Disclose observed confusion matrix.

## Mitigation, contextual impact, and retesting

Versione maps and rules, measure event loss and adjust windows by actual delay. Retest with legitimate independent sample and preserve track. Evaluate the impact by asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

Aggregated accuracy depends on prevalence. Absence of alert requires proof of intake and coverage.

## Primary references

- [Primary reference](https://github.com/SigmaHQ/sigma-specification)

## Related article

- Screening, containment, recovery and EDR coverage

Origin in CyberSec 2.0.2: `deteccao-sigma-qualidade`. The primary source and applicable versions are in the text. SHA-256 of the original body: `2b5614b37aa252f84f632dac5dcc2611e96f885f9dbc9ea73e7397284201af5d`.
