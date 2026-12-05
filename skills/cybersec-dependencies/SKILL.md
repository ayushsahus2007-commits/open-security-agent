---
name: cybersec-dependencies
description: "Review dependencies, build provenance, CI isolation, and security advisories."
---

# Supply chain and dependencies

1. Identify the ecosystem, lockfile, installed revision, and the package actually shipped. Review the authoritative advisory and affected range.
2. Distinguish package presence, reachable use, configuration, and observed impact. Prioritize with the actual deployment and available mitigations.
3. Check build permissions, artifact provenance, and secret delivery. Recommend an approved update and verify regressions using the normal project suite.

## Reference material

- [SBOM and provenance](references/supply-chain-provenance-sbom.md)
- [CI isolation and secrets](references/supply-chain-ci-secrets.md)
- [Advisory prioritization](references/governance-cve-prioritization.md)
- [Evidence reconciliation](references/governance-vulnerability-triage.md)
