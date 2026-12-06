---
id: "research-threat-modeling-architecture-review"
domain: "research"
title: "Threat modeling (STRIDE), trust boundaries and architectural anti-patterns"
source_url: "https://owasp.org/www-community/Threat_Modeling_Process"
source_version: "OWASP ASVS 5.0 V15 / STRIDE"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1008", "CWE-657"]
owasp_ids: ["A06:2025"]
asvs_chapters: ["V15"]
attack_ids: []
related_ids: ["architecture-policy-adapters", "architecture-tenant-jobs", "architecture-adaptive-assessment-workflow"]
---
# Threat modeling (STRIDE), trust boundaries and architectural anti-patterns

## Control objective

High-impact breaches often stem from architectural design flaws rather than single-line coding bugs. Before auditing individual files, build a lightweight threat model mapping actors, assets, data flows, and trust boundaries, and systematically evaluate STRIDE categories (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) against systemic architectural anti-patterns.

## Architecture and review signals

- **Confused Deputy**: a privileged backend service, worker, or AI agent acts on an untrusted caller's target identifier without verifying that the caller is authorized for that target.
- **Split-Brain Authorization**: access control enforced in one entry point (e.g., REST API) while duplicated or omitted in another (GraphQL, background worker, admin route, cache, or direct DB client).
- **Fail-Open Defaults**: authentication, authorization, feature-flag, or rate-limit checks that allow traffic when a downstream dependency times out or a config variable is unset.
- **Ambient Authority**: credentials, cookies, or cloud instance roles automatically attached to outbound calls or sub-processes without explicit scoping.
- **Missing Defense-in-Depth**: a single perimeter check (for example frontend validation or API gateway routing) protecting sensitive data with zero enforcement at the domain or storage layer.

## Defensive pattern

Document an explicit trust-boundary diagram listing every entry point, identity source, policy decision point (PDP), policy enforcement point (PEP), data store, queue, and external integration. Centralize authorization invariants in a single authoritative boundary enforced across all callers, default every security decision to fail-closed, and record architectural trade-offs in an Architecture Decision Record (ADR).

## Verification

Review the threat model against actual source code and deployment manifests to confirm every mapped trust boundary has a verified, fail-closed control and corresponding regression test. Re-run threat modeling whenever a new actor, data store, external integration, or privilege level is introduced.

## Primary references

- [OWASP Threat Modeling Process](https://owasp.org/www-community/Threat_Modeling_Process)
- [OWASP ASVS 5.0 V15 Secure Coding and Architecture](https://owasp.org/www-project-application-security-verification-standard/)
- [MITRE CWE-1008](https://cwe.mitre.org/data/definitions/1008.html)
