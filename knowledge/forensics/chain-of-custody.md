---
id: "forensics-chain-of-custody"
title: "Chain of custody, integrity and forensic derivatives"
domain: "forensics"
subdomain: "chain-of-custody"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/86/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["forensics-timeline"]
cwe_ids: []
attack_ids: []
language: "en"
sha256: "92377aaf23f05c831d56bd5f7105f95fd7bb04c1b229638670f82be829acbe21"
---
# Chain of custody, integrity and forensic derivatives

## Technical overview and architecture

Acquisition creates preserved original, working copies and derivatives with own hashes. Custody documents transfers and condition.

## Prerequisites

Define authority, scope, source, operator, device, window, timezone and acquisition methodology.

## Invariants and trust boundaries

Original hash remains verifiable. Changes generate derivative with tool, version and command registered under data policy. Authority and clock have distinct tracks.

## Failure classes, evidence, and false positives

Live acquisition changes memory and some system metadata. Accidental writing, compression and incomplete streams alter hashes.

## Authorized assessment and evidence interpretation

Use synthetic image and logs, register intake and compare hash in two points. Validate truncated data and recalculation process.

## Mitigation, contextual impact, and retesting

Use controlled storage, record parameters, and restrict access. Preserve original before transforming and retesting check of derivatives. Evaluate the impact by the asset, the effective authority, and the observable condition described in the analysis.

## Limitations and open questions

Hash confers byte identity. Authenticity of origin depends on the chain of custody.

## Primary references

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/86/final)

## Related article

- [Timelines from disk, memory, and logs](timeline.md)
