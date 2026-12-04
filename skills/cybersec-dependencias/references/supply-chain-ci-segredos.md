# CI/CD isolation and life cycle of secrets

## Technical overview and architecture

IC executes contributions under its own identity. The release plan should separate revision, build and promotion. Tokens federated link credentials to the context.

## Prerequisites

Mapeie runners, workflow permissions, events, environment secret, transitive dependencies and publication.

## Invariants and trust boundaries

Unrevised contribution enters an environment without secrets and with minimum permissions. Promotion requires identity, branch or event and coherent conditions.

## Failure classes, evidence, and false positives

Persistent Runner can load status from another job. Workflow dependence by tag is changeable. Log masking covers limited patterns.

## Authorized assessment and evidence interpretation

Review exported workflows and hypothetical tokens. Compare PR permissions, branch, release and dependency jobs with trusted matrix.

## Mitigation, contextual impact, and retesting

Use ephemeral runners, short identities, fixed dependencies and protected promotion. Retest revocation and rotation without real secrets. Evaluate the impact by the asset, the effective authority and the observable condition described in the analysis.

## Limitations and open questions

Runners themselves and hosted have different limits. Provence depends on the boundary that controls execution and identity.

## Primary references

- [Primary reference](https://slsa.dev/spec/v1.2/requirements)

## Related article

- [SBOM, provenance and promotion of artifacts](supply-chain-provenance-sbom.md)

Origin in CyberSec 2.0.2: `supply-chain-ci-segredos`. The primary source and applicable versions are in the text. SHA-256 of the original body: `51b5a1c5cd72eb8131277120b3a835bcae510035755638ed5620680e4928ce4c`.
