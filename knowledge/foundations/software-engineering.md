---
id: "foundations-software-engineering"
domain: "foundations"
title: "Software Engineering and Change Contracts"
source_url: "https://csrc.nist.gov/pubs/sp/800/218/final"
source_version: "NIST SP 800-218 (SSDF 1.1) / SLSA 1.0 / OpenSSF Scorecard checks"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-439", "CWE-489", "CWE-636"]
owasp_ids: ["A06:2025", "A08:2025"]
asvs_chapters: ["V13", "V15"]
attack_ids: ["T1195.002"]
related_ids: ["supply-chain-ci-secrets", "supply-chain-release-integrity-dependency-cooldowns", "research-root-cause", "research-threat-modeling-architecture-review"]
---
# Software Engineering and Change Contracts

## Control objective

Most vulnerabilities arrive with a change. A refactor drops an authorization check, a new endpoint skips the middleware, a migration exposes a column, a flag flips a default, a dependency upgrade alters behaviour. The engineering process decides whether that change is seen, tested and reversible. Inventory how a change reaches production (branches, review rules, CI gates, deploy approvals, the hotfix path), which security properties have executable tests, and who can bypass each gate.

## Architecture and review signals

- A default branch that can be bypassed: direct pushes, administrators exempt, self-approval, approvals that survive new commits, status checks that are not required.
- No code owners for authentication, authorization, cryptography, CI configuration and infrastructure code; a pipeline definition that the pull request it gates can edit.
- Security invariants without tests: no negative cases for another tenant, a lower role or an anonymous caller, and no regression test attached to past vulnerability fixes.
- Controls applied per route by convention, so each new handler must remember a decorator; no test that enumerates routes and asserts an authorization declaration on each.
- Contract changes without versioning: the meaning of an API field, a default value, an error code or a configuration option changes silently; major dependency upgrades merged without reading the changelog (CWE-439).
- Debug and test affordances on release paths: debug endpoints, verbose errors, test accounts, `if env != "prod"` bypasses, flags that default to permissive when the flag service is unreachable (CWE-489).

## Defensive pattern

Use the NIST SSDF as the baseline: protect code against unauthorised change (PS.1), review and analyse it (PW.7), test the executable (PW.8), ship secure default settings (PW.9), and find the root cause of each vulnerability (RV.3). Require review by a second person on every change to the default branch, required status checks, and owner review for sensitive paths.

Make the secure behaviour the framework default: a router that denies unless a policy is declared, one central authorization layer. Write down the contract each module guarantees (input validated, caller authorised, tenant scoped) and test it. Land every security fix with a test that failed before the fix. Version externally visible behaviour, make flags fall back to the safe value, and keep changes small enough to revert.

## Verification

Run OpenSSF Scorecard on the repository and review the `Branch-Protection`, `Code-Review`, `Token-Permissions`, `Dangerous-Workflow` and `Pinned-Dependencies` results. In a test repository, attempt a direct push to the default branch, a self-approved pull request and a fork pull request that edits the workflow file; each should be blocked. Add a route-coverage test that fails the build when a route has neither an authorization declaration nor an explicit public marker. As a mutation check, delete one authorization check on a branch and confirm CI fails.

## Primary references

- [NIST SP 800-218: Secure Software Development Framework (SSDF) Version 1.1](https://csrc.nist.gov/pubs/sp/800/218/final)
- [SLSA specification v1.0](https://slsa.dev/spec/v1.0/)
- [OpenSSF Scorecard checks](https://github.com/ossf/scorecard/blob/main/docs/checks.md)
- [OWASP Top 10:2025 A06 Insecure Design](https://owasp.org/Top10/2025/A06_2025-Insecure_Design/)
- [CWE-439: Behavioral Change in New Version or Environment](https://cwe.mitre.org/data/definitions/439.html)
