---
id: "supply-chain-provenance-sbom"
domain: "supply-chain"
title: "SBOM, provenance and promotion of artifacts: SLSA, in-toto, Sigstore and VEX"
source_url: "https://slsa.dev/spec/v1.2/"
source_version: "SLSA 1.2 / in-toto Statement v1 / Sigstore cosign / CycloneDX (ECMA-424) / SPDX 3.0 / CISA VEX minimum requirements"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-494", "CWE-345", "CWE-347", "CWE-1395"]
owasp_ids: ["A03:2025", "A08:2025"]
asvs_chapters: ["V15"]
attack_ids: ["T1195.002", "T1195.001"]
related_ids: ["supply-chain-release-integrity-dependency-cooldowns", "supply-chain-ci-secrets", "supply-chain-advisory-freshness", "ai-model-supply-chain"]
---
# SBOM, provenance and promotion of artifacts: SLSA, in-toto, Sigstore and VEX

## Control objective

A deployment system that accepts any image with the right name runs whatever was pushed last. Provenance states which builder produced an artifact from which source; an SBOM states what is inside it; a signature binds both to one digest. Each is useless unless a gate verifies it before promotion. Inventory artifact registries, the builders allowed to publish, the attestations stored next to each artifact, and every promotion or admission point that should check them.

## Architecture and review signals

- Promotion or deployment by mutable tag (`:latest`, `:v1`) instead of `name@sha256:<digest>`.
- Provenance that is generated but never verified, or verified only for signature validity without checking the signer identity and builder.
- A verifier that does not compare the attestation `subject` digest with the artifact being deployed, so provenance of another build passes.
- Provenance written by the build script itself. SLSA Build L3 requires that the build platform generates it and that the build steps cannot reach the signing material.
- `cosign verify` run with a regular expression for identity that matches any workflow in an organization, or with no `--certificate-oidc-issuer`.
- An SBOM generated from the source manifest rather than from the built image, so vendored, statically linked or base-image components are missing.
- Scanner findings suppressed by hand with no VEX statement recording status and justification.

## Defensive pattern

Emit SLSA provenance as an in-toto Statement (`_type` `https://in-toto.io/Statement/v1`, `predicateType` `https://slsa.dev/provenance/v1`) from a hosted builder. The verifier follows the SLSA procedure: check the envelope signature against a trusted root, match `subject` to the artifact digest, then compare `runDetails.builder.id`, `buildDefinition.buildType` and `externalParameters` (source repository, ref, workflow path) with written expectations. With Sigstore keyless signing, pin both `--certificate-identity` and `--certificate-oidc-issuer` to the exact release workflow.

Produce the SBOM from the final artifact in CycloneDX or SPDX, include package URL identifiers and hashes, and attach it as an attestation on the same digest. Record exploitability decisions as VEX (OpenVEX, CSAF or CycloneDX) using the statuses `not_affected`, `affected`, `fixed` and `under_investigation`, with a justification for `not_affected`. Enforce the checks at promotion and again at cluster admission, and fail closed when an attestation is absent.

## Verification

In a test registry, build one image through the release workflow and one by hand. Run `cosign verify` and `cosign verify-attestation` with the pinned identity and issuer against both digests; the hand-built one must fail. Copy the valid attestation onto a different digest and confirm the gate rejects the subject mismatch. For GitHub artifact attestations run `gh attestation verify <file> --repo <org>/<repo>`. Diff the SBOM component list against the lockfile and the package database inside the image. Deploy an unsigned image to the test cluster and expect the admission denial.

## Primary references

- [SLSA specification v1.2](https://slsa.dev/spec/v1.2/)
- [SLSA v1.2, Build provenance](https://slsa.dev/spec/v1.2/build-provenance)
- [SLSA v1.2, Verifying artifacts](https://slsa.dev/spec/v1.2/verifying-artifacts)
- [in-toto Attestation Framework, Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
- [Sigstore, Verifying signatures with cosign](https://docs.sigstore.dev/cosign/verifying/verify/)
- [CycloneDX specification overview](https://cyclonedx.org/specification/overview/)
- [SPDX specifications](https://spdx.dev/use/specifications/)
- [CISA, Minimum Requirements for Vulnerability Exploitability eXchange (VEX)](https://www.cisa.gov/resources-tools/resources/minimum-requirements-vulnerability-exploitability-exchange-vex)
