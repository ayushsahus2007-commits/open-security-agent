---
id: "foundations-programming-languages"
title: "Type systems, error handling, and interfaces"
domain: "foundations"
subdomain: "programming-languages"
source_id: "llvm"
source_url: "https://llvm.org/docs/LangRef.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.658383+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-object-and-function-authorization"]
cwe_ids: ["CWE-703", "CWE-843"]
attack_ids: []
language: "en"
sha256: "2c8dcb47e52a7dfa3111481cf0eebc754a0e8951fa3ed60a3dfcbcd8788f3f13"
---
# Type systems, error handling, and interfaces

## Model and invariant

Type is a data construction contract, with checks at different times. Nullability, ownership, collection limits and errors have different representations on the FFI limits, serialization and persistence. Compiler can prove more or less than the application system requires.

## Border of trust and interpretation

A valid schema does not establish authorization. Discard error or conversion to a broad type weakens invariants. Crossing language or library requires confirming representation, lifetime and alignment.

## Validation with synthetic evidence

Model a synthetic DTO with absent field, empty present and null. Requires different decisions, if required by the contract, and negative test at parsing edge and persistence. Register entries, environment version, expected results, observed and sample limitations.

## References

- [Primary source](https://llvm.org/docs/LangRef.html)
- [Application to safety](../apis/object-and-function-authorization.md)
