---
id: "binaries-binary-mitigations"
title: "ASLR, DEP, CFI and evidence of ongoing mitigation"
domain: "binaries"
subdomain: "binary-mitigations"
source_id: "microsoft"
source_url: "https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["binaries-binary-formats-abi"]
cwe_ids: ["CWE-119"]
attack_ids: []
language: "en"
sha256: "b46846ca0aa148cc23b92576d3dd156bf4c81af8841afd1cf5ef1cbb750d7214"
---
# ASLR, DEP, CFI and evidence of ongoing mitigation

## Technical overview and architecture

ASLR randomizes positioning, DEP/NX limits memory execution, CFI checks indirect control destinations and shadow stack protects the integrity of returns according to platform.

## Prerequisites

List system, CPU, loader, libraries, compile flags and effective policy.

## Invariants and trust boundaries

The benefit depends on the effective set in the process, libraries and hardware. Build, loader and OS mitigations have distinct responsibilities.

## Failure classes, evidence, and false positives

Build metadata can signal intention without enforcement. Compatibility with plugins can require separate treatment.

## Authorized assessment and evidence interpretation

Compare benign executable static analysis and test process protection status. Confirm configuration on supported versions and architectures.

## Mitigation, contextual impact, and retesting

Enable applicable protections, remove old libraries, and use compatibility and coverage regression tests. Evaluate the impact by the asset, effective authority, and observable condition described in the analysis.

## Limitations and open questions

Partial telemetry does not measure coverage of each module. Mitigations reduce residual risk without correcting memory failure.

## Primary references

- [Primary reference](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)

## Related article

- [ELF, PE, Mach-O and ABI boundaries](binary-formats-abi.md)
