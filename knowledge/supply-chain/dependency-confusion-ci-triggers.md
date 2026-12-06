---
id: "supply-chain-dependency-confusion-ci-triggers"
domain: "supply-chain"
title: "Dependency confusion, lockfile integrity and CI trigger injection"
source_url: "https://cwe.mitre.org/data/definitions/829.html"
source_version: "CWE 5.0 / SLSA / NIST SSDF"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-427", "CWE-829", "CWE-1357"]
owasp_ids: ["A03:2025", "A08:2025"]
asvs_chapters: ["V15"]
attack_ids: ["T1195.001"]
related_ids: ["supply-chain-ci-secrets", "supply-chain-provenance-sbom"]
---
# Dependency confusion, lockfile integrity and CI trigger injection

## Control objective

Modern software builds execute third-party code during package installation and CI workflows before the application ever reaches production. Audit package manager configuration, lockfile enforcement, private-registry scoping, and CI/CD workflow triggers (such as GitHub Actions `pull_request_target` and `workflow_run`).

## Architecture and review signals

- Unscoped internal package names resolved from both a private registry and public npm/PyPI/Maven registries (dependency confusion), or typosquatted direct dependencies.
- CI builds installing packages without frozen lockfiles (`npm ci`, `uv sync --frozen`, `pip --require-hashes`) or executing arbitrary `postinstall` / `setup.py` scripts with access to release secrets.
- GitHub Actions workflows using `pull_request_target` that check out untrusted fork code (`head.sha`) while holding write `GITHUB_TOKEN` or repository secrets, or interpolating untrusted PR titles/branch names into `run:` shell steps.
- Third-party CI actions pinned to mutable tags (`@v4`, `@main`) instead of immutable full commit SHAs.

## Defensive pattern

Scope internal packages to verified namespaces (`@org/*`) and configure registries to never fall back to public indexes for internal scopes. Enforce frozen lockfiles with integrity hashes in CI and disable lifecycle install scripts where not required. Pin third-party GitHub Actions to full 40-character commit SHAs, declare minimal `permissions:` per job, never check out untrusted fork code inside `pull_request_target`, and pass event metadata through `env:` variables rather than inline `${{ ... }}` shell interpolation.

## Verification

Audit `.github/workflows/*.yml`, `.npmrc`, `pip.conf`, and lockfiles for mutable tags, dangerous triggers, and missing hash checks. Pair OSV-Scanner or Dependabot exports with reachability review and verify CI jobs fail when lockfiles drift from manifests.

## Primary references

- [GitHub Actions Security Hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
- [MITRE CWE-829](https://cwe.mitre.org/data/definitions/829.html)
- [NIST SSDF SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final)
