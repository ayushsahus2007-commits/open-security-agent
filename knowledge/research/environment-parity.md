---
id: "research-environment-parity"
title: "Deployment parity and effective policy evidence"
domain: "research"
source_url: "https://asvs.owasp.org/"
language: "en"
review_status: "editorial"
cwe_ids: []
owasp_ids: ["A02:2025"]
asvs_chapters: ["V13"]
attack_ids: []
sha256: "f728967885c7ba395a0ecc1eceb519431f655c34bf9a0ac233720c42449f3236"
---
# Deployment parity and effective policy evidence

## Control objective

Bind a security conclusion to the release, configuration, and identity that actually served the operation. A repository declaration, a build artifact, and a runtime policy can describe three different states. Environment overrides, feature flags, gateway rules, and rollout stages can change the decision path after the source review.

## Verification

Record the reviewed commit, intended artifact digest, owner-supplied deployed digest, environment profile, and active policy version. Reopen any mismatch with the service owner. In a disposable test environment, run the project's normal positive and denied control cases after startup. Record the policy decision and resulting state using synthetic identities. Repeat after an override change and a rollback.

## Common evidence gaps

An unversioned screenshot, a test against a development identity provider, or a CI pass on a different commit leaves production parity unresolved. Treat independently supplied deployment observations as a separate evidence source. Avoid collecting production credentials or copying raw logs when a redacted effective-policy record is sufficient.

## Primary reference

- [Project guidance](https://asvs.owasp.org/)
