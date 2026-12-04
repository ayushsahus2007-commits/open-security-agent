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

- [CI/CD isolation and life cycle of secrets](supply-chain-ci-segredos.md)

Origin in CyberSec 2.0.2: `supply-chain-provenance-sbom`. The primary source and applicable versions are in the text. SHA-256 of the original body: `aace85f4c7164b78f8d975904ee6e83b27f2ea639a789516b525cff03804f35f`.
