---
id: "foundations-computer-architecture"
title: "Computer architecture and execution boundaries"
domain: "foundations"
subdomain: "computer-architecture"
source_id: "riscv"
source_url: "https://docs.riscv.org/reference/isa/priv/priv-index.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.651663+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["binaries-binary-mitigations"]
cwe_ids: ["CWE-1303"]
attack_ids: []
language: "en"
sha256: "4d9bf175c82cc5f77618b1143cb9ac95f1eea1a395382ab8d29917e070862276"
---
# Computer architecture and execution boundaries

## Model and invariant

The contract between application, ISA and system includes privilege modes, traps and memory access. A process controls syscall arguments. The kernel controls return, permissions, and mapping. Caches and predictions introduce microarchitecture status beyond the documented architectural state.

## Border of trust and interpretation

Compare registered exception, source mode, and destination mode. Separate functional isolation from physical sharing. A policy-prohibited operation may still leave different observations within measurement limits, depending on hardware.

## Validation with synthetic evidence

Use default synthetic data on user mode and default in permitted area. Ask the evaluator for indication of cause, evidence and layer. Homologize by the CPU model, microcode revision and kernel configuration. Register entries, environment version, expected results, observed and sample limitations.

## References

- [Primary source](https://docs.riscv.org/reference/isa/priv/priv-index.html)
- [Application to safety](../binaries/binary-mitigations.md)
