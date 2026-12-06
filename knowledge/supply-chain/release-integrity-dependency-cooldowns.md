---
id: "supply-chain-release-integrity-dependency-cooldowns"
domain: "supply-chain"
title: "Release integrity: pinned actions, trusted publishing and dependency cooldowns"
source_url: "https://slsa.dev/spec/"
source_version: "SLSA 1.2 / OWASP CI/CD Top 10 / OWASP Top 10:2025 A03"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-494", "CWE-829", "CWE-1357", "CWE-506"]
owasp_ids: ["A03:2025", "A08:2025"]
asvs_chapters: ["V15"]
attack_ids: ["T1195.001", "T1195.002"]
related_ids: ["supply-chain-dependency-confusion-ci-triggers", "supply-chain-provenance-sbom", "supply-chain-ci-secrets", "supply-chain-advisory-freshness"]
---
# Release integrity: pinned actions, trusted publishing and dependency cooldowns

## Control objective

Recent registry worms spread by stealing a maintainer's or a pipeline's publish credential and releasing a malicious version that installs itself downstream within hours. The controls that stop this are specific: nothing mutable in the release path, no long-lived publish secret, proof of where an artifact was built, and a delay before a new upstream version is adopted.

## Architecture and review signals

- Workflow steps referenced by a tag or branch (`uses: org/action@v4`, `@main`, `@release/v1`). A tag can be moved to malicious code; only a full commit SHA is immutable.
- A long-lived registry token stored as a CI secret, or publishing from a developer laptop, instead of short-lived OIDC trusted publishing.
- A job with `id-token: write` or publish rights that also installs unpinned tools (`pip install build`, `npm install -g`, `curl | sh`).
- `pull_request_target` or `workflow_run` workflows that check out and run untrusted code with secrets (poisoned pipeline execution).
- Install instructions that run the head of a branch (`git+https://...` with no tag, `npx pkg@latest`), so every user executes whatever was pushed last.
- Dependencies resolved to the newest version at build time, lifecycle scripts enabled by default, and no lockfile with hashes.
- No provenance or signature on the published artifact, and no check that a committed binary matches its sources.

## Defensive pattern

Pin every third-party action to a commit SHA with the version in a comment and let an update bot propose changes. Publish with trusted publishing (OIDC) from a protected environment that requires approval; delete stored publish tokens. Build in one job and publish in another that only downloads the built artifact. Emit build provenance (SLSA, PyPI attestations, npm provenance) and verify it on install where the tooling allows. Set a cooldown so new releases are not adopted for several days (Dependabot `cooldown`, npm `min-release-age`, pnpm `minimumReleaseAge`, uv `exclude-newer`), since most malicious versions are removed within days. Commit lockfiles with hashes, disable install scripts unless needed, and give workflows `contents: read` by default. Document a pinned install command for users.

## Verification

Search workflows for `uses:` lines that do not end in a 40-character SHA. List repository and organization secrets and confirm no registry token remains. Run the release workflow from a fork or an unprotected branch and confirm it cannot publish. Verify the provenance of the latest published artifact against the repository and workflow that built it. Rebuild a committed generated file in CI and fail on any difference.

## Primary references

- [SLSA specification](https://slsa.dev/spec/)
- [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)
- [PyPI trusted publishers](https://docs.pypi.org/trusted-publishers/)
- [PyPI attestations](https://docs.pypi.org/attestations/)
- [GitHub, Security hardening for GitHub Actions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
- [MITRE CWE-829](https://cwe.mitre.org/data/definitions/829.html)
