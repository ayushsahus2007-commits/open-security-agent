---
id: "sistemas-linux-confinamento"
title: "Linux, services and isolation composition"
domain: "sistemas"
subdomain: "linux-confinamento"
source_id: "linux"
source_url: "https://docs.kernel.org/userspace-api/seccomp_filter.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["sistemas-windows-token"]
cwe_ids: ["CWE-250", "CWE-732"]
attack_ids: []
language: "en"
sha256: "d5cf56fe88b66a0ecc2a84ecaf1fba7c119dace5002641e6684ea7a2a81a413f"
---
# Linux, services and isolation composition

## Technical overview and architecture

DAC controls owner and mode, capabilities divide authority, namespaces delimit vision, cgroups regulate resources and secimp restricts syscalls. LSM applies additional policy.

## Prerequisites

 Collect kernel, distro, supervisor, UID/GID, capabilities, namesspaces, secump, LSM, mounts and logs.

## Invariants and trust boundaries

 Defaults should fall into the minimum effective privilege. Protection depends on assembly, open descriptors, effective capabilities and LSM context. Denial logs need origin and timestamp.

## Failure classes, evidence, and false positives

Service configured with restrictions can inherit broader context. Timeout, LSM and DAC permission error can produce similar symptoms.

## Authorized assessment and evidence interpretation

 Study systemd unit and fixtures of events. Confirm effective UIDs, sets of capabilities, expected mounts, syscall of benign application and cgroup limits.

## Mitigation, contextual impact, and retesting

Combine filesystem isolation, dedicated identities, secconmp, LSM and updates. Clean boot retest, recharge, rotation and legitimate data persistence paths. Evaluate the impact by the asset, effective authority, and the observable condition described in the analysis.

## Limitations and open questions

Seccomp's presence confirms filtering. Security depends on effective filter and host border.

## Primary references

- [Primary reference](https://docs.kernel.org/userspace-api/seccomp_filter.html)

## Related article

- [Windows, service access and protection tokens](windows-token.md)
