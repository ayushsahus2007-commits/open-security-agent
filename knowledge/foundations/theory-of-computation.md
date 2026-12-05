---
id: "foundations-theory-of-computation"
title: "Automata, protocols, and limits of analysis"
domain: "foundations"
subdomain: "theory-of-computation"
source_id: "mit-mcs"
source_url: "https://ocw.mit.edu/courses/6-042j-mathematics-for-computer-science-spring-2015/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.664285+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["web-sessions-and-origins"]
cwe_ids: ["CWE-841"]
attack_ids: []
language: "en"
sha256: "97b03fd43ac6f0f7c4a34f92a313df43fd2b1aaf6b5a1ebc3660f113900d0bd8"
---
# Automata, protocols, and limits of analysis

## Model and invariant

A finite automaton describes states, alphabet and transitions of a limited scope protocol. Properties can be evaluated by reachability in this model. Unlimited state and arbitrary entry make the general analysis different from the finite case.

## Border of trust and interpretation

If the log observes only a few states, conclusions on non-observable transitions need hypothesis. A compiled implementation may differ from the parser specification or error recovery.

## Validation with synthetic evidence

Represent new, valid, revoked and expired session. Check state-allowed operations with benign events. Declare how replay and versions change the test. Register entries, environment version, expected results, observed results, and sample limitations.

## References

- [Primary source](https://ocw.mit.edu/courses/6-042j-mathematics-for-computer-science-spring-2015/)
- [Application to safety](../web/sessions-and-origins.md)
