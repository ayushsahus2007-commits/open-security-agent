---
id: "fundamentos-metodos-formais"
title: "Formal methods, safety, and liveness"
domain: "fundamentos"
subdomain: "metodos-formais"
source_id: "tla"
source_url: "https://lamport.azurewebsites.net/tla/tla.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.663360+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-tenant-isolation"]
cwe_ids: []
attack_ids: []
language: "en"
sha256: "13cb8358eb2e0c4b7f0529126e336a3bd4a16c01056e7e6dd8add9deee3c723e"
---
# Formal methods, safety, and liveness

## Model and invariant

 Safety prohibits undue states. Liveness requires progress under stated hypotheses, such as eventual delivery or fair scheduling. A model checker lists states of finite model and displays counterexample to property.

## Border of trust and interpretation

Use small actors, finite objects and explicit failures. Formal validation covers the model and its relationship with implementation must be demonstrated. Status limits can suppress the relevant situation.

## Validation with synthetic evidence

Model obtaining permission, queue, revocation and consumption. Check that a delegate job without permission does not deliver artifact and that a valid task may progress. Register entries, environment version, expected results, observed results and sample limitations.

## References

- [Primary source](https://lamport.azurewebsites.net/tla/tla.html)
- [Application to safety](../apis/tenant-isolation.md)
