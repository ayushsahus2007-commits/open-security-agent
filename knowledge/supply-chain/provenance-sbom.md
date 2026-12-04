---
id: "supply-chain-provenance-sbom"
title: "SBOM, provenance and promotion of artifacts"
domain: "supply-chain"
subdomain: "provenance-sbom"
source_id: "slsa"
source_url: "https://slsa.dev/spec/v1.2/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["supply-chain-ci-segredos"]
cwe_ids: ["CWE-494"]
attack_ids: []
language: "en"
sha256: "e6dac7f2bfe6debd67c158b11c4067048a7b4588aaef0b830f98bb58ced0dea7"
---
# SBOM, provenance and promotion of artifacts

## Technical overview and architecture

SBOM would invent components, provenance describes origin and process of build and signature protects authenticity of the document and its association to the artifact.

## Prerequisites

 Collect digest, commit, build, builder identity, attestations, SBOM and promotion policy.

## Invariants and trust boundaries

 Accurate verification connect subject digest, signature identity, builder allowed, release and policy. SBOM needs to match the distributed artifact.

## Failure classes, evidence, and false positives

Mutable tag, provenance of another digest and absent transitive dependency break the chain. Scanner may confuse name, version or ecosystem.

## Authorized assessment and evidence interpretation

 Validate fixtures of attestations with equal and different digest and synthetic trust policy. Compare SBOM with lockfile and packaged binary metadata.

## Mitigation, contextual impact, and retesting

 Promote by digest, block absence of required evidence and compare release with the authorized build. Keep time and track exceptions. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

A valid signature proves control of the signature key. Validity of the builder and scope of the authorization depend on the verified policy.

## Primary references

- [Primary reference](https://slsa.dev/spec/v1.2/)

## Related article

- [CI/CD isolation and life cycle of secrets](ci-segredos.md)
