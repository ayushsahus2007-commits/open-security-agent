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

- Windows, service access and protection tokens

Origin in CyberSec 2.0.2: `sistemas-linux-confinamento`. The primary source and applicable versions are in the text. SHA-256 of the original body: `28498a63d2442d3d3cbbd81d647b863496910d9dc9b774b51021baadd732f588`.
