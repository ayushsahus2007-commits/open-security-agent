---
name: cybersec-dependencies
description: "Review dependencies, build provenance, CI isolation, and security advisories."
---

# Supply chain and dependencies

1. Identify the ecosystem, lockfile, installed revision, and the package actually shipped. Review the authoritative advisory and affected range.
2. Distinguish package presence, reachable use, configuration, and observed impact. Prioritize with the actual deployment and available mitigations.
3. Check build permissions, artifact provenance, and secret delivery. Recommend an approved update and verify regressions using the normal project suite.

## Reference material

- [SBOM, provenance and promotion of artifacts: SLSA, in-toto, Sigstore and VEX](references/supply-chain-provenance-sbom.md)
- [CI/CD secret isolation and lifecycle: workload identity federation, scoping and fork exposure](references/supply-chain-ci-secrets.md)
- [Prioritization with CVE, CWE, CVSS v4.0, EPSS, KEV, SSVC and reachability](references/governance-cve-prioritization.md)
- [Reconciliation of evidence in vulnerability triage](references/governance-vulnerability-triage.md)
- [Dependency confusion, lockfile integrity and CI trigger injection](references/supply-chain-dependency-confusion-ci-triggers.md)
- [Release integrity: pinned actions, trusted publishing and dependency cooldowns](references/supply-chain-release-integrity-dependency-cooldowns.md)
