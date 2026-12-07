---
id: "offensive-white-box-reachability-hypothesis-trees"
domain: "offensive"
title: "White-box reachability analysis, hypothesis task trees and disproof gates"
source_url: "https://owasp.org/www-project-web-security-testing-guide/"
source_version: "OWASP WSTG 4.2 / ASVS 5.0 / NIST SP 800-115"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-20", "CWE-89", "CWE-94", "CWE-918", "CWE-863"]
owasp_ids: ["A01:2025", "A05:2025", "A06:2025"]
asvs_chapters: ["V1", "V4", "V5"]
attack_ids: ["T1190", "T1595"]
related_ids: ["offensive-autonomous-pentest-agent-architecture", "offensive-web-application-assessment", "offensive-reporting-severity-retest", "offensive-engagement-authorization-scope"]
---
# White-box reachability analysis, hypothesis task trees and disproof gates

## Control objective

Automated code reviews and autonomous pentest agents routinely drown engineering teams in unverified pattern-matching alerts and speculative best-practice nits. High-precision authorized white-box assessment replaces blind grep scanning with three disciplined stages: deterministic Phase 0 attack-surface discovery, a structured Hypothesis Task Tree (PTT) that tracks concrete source-to-sink hypotheses, and an adversarial disproof gate that tries to falsify every candidate finding before assigning severity. No finding is marked confirmed unless reachability from an untrusted entry point to a dangerous sink is traced across real files and surviving controls are accounted for.

## Architecture and review signals

- Flat lists of regex hits or SAST alerts reported directly as high-severity vulnerabilities without checking whether an external caller can reach the sink or whether middleware enforces authentication, authorization, or schema validation.
- Multi-step agent loops that lose track of already-tested routes, repeat dead-end probes, or drift outside the authorized scope because state is held only in unstructured chat prose.
- Findings assigned `high` or `critical` severity while their own text admits "needs validation", "potential", or "unverified", inflating noise and eroding developer trust.
- Missing call-chain slicing: reviewing a sink function in isolation without inspecting the route decorator, auth guard, input deserializer, and tenant-isolation query predicate upstream.
- Omission of a disproof step, allowing sanitized inputs, allow-listed URLs, parameterized queries, or framework-level CSRF/escape protections to be misreported as exploitable flaws.

## Defensive pattern

Begin every authorized engagement with `python3 -m open_security_agent discover --scope <repo>` to build an offline, deterministic inventory of stacks, HTTP/RPC/CLI entry points, sensitive sinks, white-box guards (`auth-guard`, `schema-validation`, `rate-limit-or-csrf`), `source_sink_files`, and an initial Hypothesis Task Tree. For **white-box review** (Shannon-style call-chain slicing), trace each candidate backward and forward across entry point -> middleware/auth guard -> schema validation -> transform -> sink and discard any static hit neutralized by upstream controls ("no reachable path, no confirmed finding"). For **Red Team validation** (Strix-style differential verification), test surviving hypotheses across distinct principal classes (unauthenticated, low-privilege tenant A, peer tenant B, admin), chain cross-boundary primitives, and deduplicate findings by shared enforcement-point root cause rather than filing per-route duplicates. Enforce the report gate with `python3 -m open_security_agent validate-findings <ledger.json> --scope <dir>` so `confirmed` findings carry a non-placeholder authorizer, an ISO-8601 engagement window, `entry_point`/`sink` locators, and a recorded `disproof_attempt`, while `needs-validation` items are forbidden from carrying a confirmed severity rating.

## Verification

Execute `python3 -m open_security_agent discover <repo> --inventory-out inventory.json` to confirm entry points, sinks, and hypothesis IDs are captured cleanly with zero secret or prose reflection. Validate the final candidate ledger with `python3 -m open_security_agent validate-findings findings.json` and assert `summary.invalid == 0`. For every surviving confirmed finding, pair it with a minimal regression test that reproduces the broken invariant and fails before the fix.

## Primary references

- [OWASP Web Security Testing Guide (WSTG) v4.2](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Application Security Verification Standard (ASVS) 5.0](https://owasp.org/www-project-application-security-verification-standard/)
- [NIST SP 800-115, Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- [MITRE CWE-863: Incorrect Authorization](https://cwe.mitre.org/data/definitions/863.html)
- [MITRE CWE-918: Server-Side Request Forgery](https://cwe.mitre.org/data/definitions/918.html)
