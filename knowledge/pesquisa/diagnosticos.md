---
id: "pesquisa-diagnosticos"
title: "Sanitizers, static warnings and triage of regressions"
domain: "pesquisa"
subdomain: "diagnosticos"
source_id: "linux"
source_url: "https://docs.kernel.org/dev-tools/kasan.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["pesquisa-causa-raiz"]
cwe_ids: ["CWE-416", "CWE-787"]
attack_ids: []
language: "en"
sha256: "5f5e3111ea1f0a2c15acd3615c097bbd3191efdb3832d0acc253a807c53f9c37"
---
# Sanitizers, static warnings and triage of regressions

## Technical overview and architecture

Instrumentation observes specific classes of behavior. Triage correlates stack, module, line, property and state of the object.

## Prerequisites

Write down toolchain, review, instrumentation configuration, build ID and date of the diagnoses already available.

## Invariants and trust boundaries

Every diagnosis needs to be associated with binary and corresponding symbols. Deduplication should preserve distinct causes with a similar symptom.

## Failure classes, evidence, and false positives

Stack after corruption can point to the effect. Instrumented build changes timing. Static warnings can explore unreachable paths according to the contract.

## Authorized assessment and evidence interpretation

Compare manufactured diagnostics and regular test traces with matching symbols. Use types, ownership and review as concurrent evidence.

## Mitigation, contextual impact, and retesting

Fix ownership, boundaries or synchronization at source, strengthen interfaces and reexecute regression suite with and without instrumentation. Evaluate the impact by the asset, effective authority, and observable condition described in the analysis.

## Limitations and open questions

Each sanitizer covers restricted classes. Temporal observations vary by load. Coverage metrics require available configuration.

## Primary references

- [Primary reference](https://docs.kernel.org/dev-tools/kasan.html)

## Related article

- [Code review and root-cause analysis for remediation](causa-raiz.md)
