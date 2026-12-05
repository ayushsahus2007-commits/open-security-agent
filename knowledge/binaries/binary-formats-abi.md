---
id: "binaries-binary-formats-abi"
title: "ELF, PE, Mach-O and ABI boundaries"
domain: "binaries"
subdomain: "binary-formats-abi"
source_id: "linux"
source_url: "https://docs.kernel.org/arch/x86/shstk.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["binaries-binary-mitigations"]
cwe_ids: ["CWE-125", "CWE-190"]
attack_ids: []
language: "en"
sha256: "7bba76fe9c021555d78f185e17aba8a42a7675146acb6eacf890150beccbecf8"
---
# ELF, PE, Mach-O and ABI boundaries

## Technical overview and architecture

ELF uses segments and sections, PE uses its layout and directories, Mach-O uses load commands. ABI fixed call, registers, alignment and data representation.

## Prerequisites

Register architecture (x86-64/ARM64), toolchain, build ID, symbols and loader configuration of benign binaries.

## Invariants and trust boundaries

The parser must apply file limits, alignment, offset overflow, and distinction between bytes on disk and memory. Symbols must match the same build.

## Failure classes, evidence, and false positives

Truncated file and parsing with wrong endianness produce apparent structure. Different version symbols distort stack tracks.

## Authorized assessment and evidence interpretation

Compare static metadata to process mappings of a benign executable. Work with relative offsets, build IDs and small reference functions.

## Mitigation, contextual impact, and retesting

Validate truncation limits and ranges, use mature libraries and retest intact files and fixtures without complete structure. Evaluate the impact by asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

Analysis in one architecture does not confirm coverage of the others. Check the ABI of each platform.

## Primary references

- [Primary reference](https://docs.kernel.org/arch/x86/shstk.html)

## Related article

- [ASLR, DEP, CFI and evidence of ongoing mitigation](binary-mitigations.md)
