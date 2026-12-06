---
id: "foundations-formal-methods"
domain: "foundations"
title: "Formal methods, safety, and liveness"
source_url: "https://github.com/tlaplus/tlaplus"
source_version: "TLA+ tools / Hypothesis / Kani / CBMC / Tamarin documentation"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-362", "CWE-841"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V15"]
attack_ids: []
related_ids: ["foundations-concurrency", "foundations-distributed-systems", "foundations-discrete-mathematics", "research-threat-modeling-architecture-review"]
---
# Formal methods, safety, and liveness

## Control objective

Formal tools answer a narrow question exactly: does this model satisfy this property within these bounds and assumptions. Reviews go wrong in both directions. A design with a rare interleaving or protocol flaw ships because tests sampled only common paths. Or a "verified" label is read as proof about code, configuration and properties that were never modelled. Inventory the components where one broken invariant is catastrophic (authorization logic, state machines, consensus, handshakes, parsers, money movement) and, for each verification claim, the tool, the property, the model scope and the assumptions.

## Architecture and review signals

- "Formally verified" with no property statement, no bound (search depth, number of nodes or messages) and no list of trusted assumptions such as the compiler, the hardware and ideal cryptography.
- A TLA+, Alloy or P model that has drifted from the implementation: not updated with the last protocol change, and no conformance or trace tests tying the two together.
- Safety checked ("nothing bad happens", an invariant) but not liveness ("something good eventually happens": the lock is released, the revocation is applied), or liveness claimed without stated fairness assumptions.
- Symbolic protocol proofs (Tamarin, ProVerif) cited as covering implementation bugs, timing leaks or weak randomness. The symbolic model treats cryptography as perfect.
- Property tests that assert only "does not crash", with generators that never produce boundary values, duplicates, Unicode or adversarial orderings.
- Bounded model checking of C or Rust (CBMC, Kani) with loop bounds too small and unwinding assertions switched off, so paths beyond the bound are silently ignored.

## Defensive pattern

Write each invariant as an executable property before arguing about it. Use property-based testing (Hypothesis, QuickCheck, proptest) for code: round trips such as `decode(encode(x)) == x`, agreement between two parsers, idempotence, and stateful tests (Hypothesis `RuleBasedStateMachine`) for workflows. Use a model checker (TLC for TLA+) for designs with concurrency and failures, with the safety property as an invariant and the liveness property as a temporal formula. Use Kani or CBMC to show absence of panics and memory errors in small parsing or `unsafe` cores, and a protocol prover for any new handshake.

Report every result in the same form: property, tool, bound, assumptions and what is not covered. Keep the model in the repository and run it in CI so it changes with the code.

## Verification

Seed a violation and confirm the method finds it: remove a lock, drop a tenant filter or accept a replayed message, then expect a counterexample trace or a failing shrunk example. Store failing Hypothesis examples as explicit `@example` cases. Run CBMC with `--unwinding-assertions` so an insufficient bound fails instead of passing. Keep the TLC output showing distinct states and depth reached, and reject a run that explored only a handful of states.

## Primary references

- [TLA+ tools (TLC model checker)](https://github.com/tlaplus/tlaplus)
- [Hypothesis documentation](https://hypothesis.readthedocs.io/en/latest/)
- [Hypothesis: stateful testing](https://hypothesis.readthedocs.io/en/latest/stateful.html)
- [Kani Rust Verifier](https://model-checking.github.io/kani/)
- [CBMC: Bounded Model Checker for C and C++](https://www.cprover.org/cbmc/)
- [Tamarin Prover](https://tamarin-prover.com/)
