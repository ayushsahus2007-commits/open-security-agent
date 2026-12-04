---
id: "supply-chain-ci-segredos"
title: "CI/CD isolation and life cycle of secrets"
domain: "supply-chain"
subdomain: "ci-segredos"
source_id: "slsa"
source_url: "https://slsa.dev/spec/v1.2/requirements"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["supply-chain-provenance-sbom"]
cwe_ids: ["CWE-522", "CWE-798"]
attack_ids: []
language: "en"
sha256: "be30e5be33bf78a99bd256334ea1a120af6079cde17343707739ac3b0f01aaa4"
---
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

- [SBOM, provenance and promotion of artifacts](provenance-sbom.md)
