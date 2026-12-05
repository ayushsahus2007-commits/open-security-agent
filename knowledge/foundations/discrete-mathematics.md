---
id: "foundations-discrete-mathematics"
title: "Discrete logic and policy specification"
domain: "foundations"
subdomain: "discrete-mathematics"
source_id: "mit-mcs"
source_url: "https://ocw.mit.edu/courses/6-042j-mathematics-for-computer-science-spring-2015/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.659585+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-tenant-isolation"]
cwe_ids: []
attack_ids: []
language: "en"
sha256: "46cad7296cd3af64ae7bdb65bf1d7a5969bb6dd81e632abafeb23f436b0737a2"
---
# Discrete logic and policy specification

## Model and invariant

Model authorization as predicate on finite sets of actor, action, object and tenant. Equivalence between two policies requires equal results for the declared universe. Counterexample to a universal is sufficient to refute that formulation.

## Border of trust and interpretation

Sample reviews cover observed cases. Combinatorial analysis needs to indicate unknown value, without converting absence of information into automatic denial. Denial and exception need explicit precedence.

## Validation with synthetic evidence

Build table 2 × 2 of local objects and actors of synthetic tenants. Check the universal property for all states and identify the omitted part of the universe. Register entries, environment version, expected results, observed results and sample limitations.

## References

- [Primary source](https://ocw.mit.edu/courses/6-042j-mathematics-for-computer-science-spring-2015/)
- [Application to safety](../apis/tenant-isolation.md)
