---
id: "supply-chain-ci-secrets"
domain: "supply-chain"
title: "CI/CD secret isolation and lifecycle: workload identity federation, scoping and fork exposure"
source_url: "https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect"
source_version: "GitHub Actions security hardening and OIDC docs (2026) / OWASP CI/CD Top 10 CICD-SEC-6 / OWASP Top 10:2025 A03"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-522", "CWE-798", "CWE-532"]
owasp_ids: ["A03:2025", "A02:2025"]
asvs_chapters: ["V13"]
attack_ids: ["T1552.001", "T1528", "T1078.004"]
related_ids: ["supply-chain-dependency-confusion-ci-triggers", "supply-chain-release-integrity-dependency-cooldowns", "supply-chain-provenance-sbom", "data-secrets-management"]
---
# CI/CD secret isolation and lifecycle: workload identity federation, scoping and fork exposure

## Control objective

A pipeline runs code from many authors under one identity. A stored cloud key or registry token that any job can read is stolen by the first compromised dependency, action or pull request, and it stays valid until someone rotates it. Inventory every repository, organization and environment secret, every job that receives one, every trigger that can start that job, and every cloud role that trusts the CI identity provider.

## Architecture and review signals

- Static cloud credentials in CI (`AWS_ACCESS_KEY_ID`, a service account JSON key, a client secret) where the provider supports OIDC federation.
- A cloud trust policy for the CI issuer with no `sub` condition, or with a wildcard such as `repo:org/*`. Any repository or branch in scope can then assume the role.
- Deploy credentials stored as repository or organization secrets, so every workflow and branch can read them, instead of environment secrets behind required reviewers and a deployment branch rule.
- `pull_request_target` or `workflow_run` workflows that check out `github.event.pull_request.head.sha` and then build, install or test it. These triggers run in the base repository context with its secrets.
- `secrets: inherit` on reusable workflow calls, or a whole `secrets` context passed to a third-party action.
- Secrets that are echoed after transformation (base64, URL encoding, a JSON blob with several fields). Log masking only redacts exact registered values.
- `actions/checkout` left with persisted credentials while the workspace or `.git` directory is uploaded as an artifact or cached.

## Defensive pattern

Replace stored cloud keys with OIDC federation: grant the job `permissions: id-token: write`, and in the cloud trust policy require the exact audience (`token.actions.githubusercontent.com:aud` equal to `sts.amazonaws.com` on AWS) and an exact subject such as `repo:ORG/REPO:environment:production`. Issue one role per environment with the minimum policy and a short session duration. Keep the remaining secrets at environment scope, protect the environment with required reviewers and allowed branches, and set the default `GITHUB_TOKEN` permission to `contents: read`.

Workflows triggered from forks by `pull_request` receive no secrets and a read-only token; keep untrusted code on that trigger. If `pull_request_target` is needed for labeling or commenting, do not check out or execute the pull request head in that job. Register derived values with `::add-mask::`, never store structured data as one secret, set `persist-credentials: false` on checkout, and rotate any secret that was printed, cached or uploaded.

## Verification

In a test repository, search workflows for `pull_request_target`, `workflow_run`, `secrets: inherit` and static key names. List secrets with `gh secret list`, `gh secret list --env <name>` and `gh secret list --org <org>` and compare against the expected inventory. Open a pull request from a fork that prints the length of a secret and confirm it is empty. From a non-allowed branch, request the federated role and expect `AssumeRoleWithWebIdentity` to fail with `AccessDenied`; from the protected environment expect success and a matching CloudTrail event. Echo a base64-encoded dummy secret and confirm whether the log shows it, to demonstrate the masking limit.

## Primary references

- [GitHub, About security hardening with OpenID Connect](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect)
- [GitHub, Configuring OpenID Connect in Amazon Web Services](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services)
- [GitHub, Using secrets in GitHub Actions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions)
- [GitHub Security Lab, Preventing pwn requests](https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/)
- [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)
- [MITRE CWE-522](https://cwe.mitre.org/data/definitions/522.html)
