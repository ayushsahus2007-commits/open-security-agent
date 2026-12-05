---
id: "foundations-hardware"
title: "Hardware, TLB, memory protection and isolation"
domain: "foundations"
subdomain: "hardware"
source_id: "riscv"
source_url: "https://docs.riscv.org/reference/isa/priv/priv-index.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.667313+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["binaries-binary-mitigations"]
cwe_ids: ["CWE-1303"]
attack_ids: []
language: "en"
sha256: "dc6691690ffd552791143463c3dd87f2d9aff3a37c848a4807fcf8436c3bd60a"
---
# Hardware, TLB, memory protection and isolation

## Model and invariant

Translation of addresses and page rights depend on architecture, implementation, virtualization and management of the OS. TLB stores translations; mapping changes require coherence as documented mechanism.

## Border of trust and interpretation

Compare architecture exposed to guest with host capabilities and effective status. Register by processor and build if NX and flow protections apply to relevant modules.

## Validation with synthetic evidence

A test VM announces memory mitigation in the kernel, and a missing artifact in the inventory. Distinguishing CPUID, configuration and enforcement observed. Register entries, environment version, expected results, observed results, and sample limitations.

## References

- [Primary source](https://docs.riscv.org/reference/isa/priv/priv-index.html)
- [Application to safety](../binaries/binary-mitigations.md)
