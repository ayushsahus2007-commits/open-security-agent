---
id: "architecture-adaptive-assessment-workflow"
domain: "architecture"
title: "Adaptive end-to-end security assessment workflow (Discovery to Retest)"
source_url: "https://owasp.org/www-project-application-security-verification-standard/"
source_version: "OWASP ASVS 5.0 / NIST SSDF"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1008"]
related_ids: ["research-threat-modeling-architecture-review", "governance-evidence-reporting"]
---
# Adaptive end-to-end security assessment workflow (Discovery to Retest)

## Control objective

Every target software system has a distinct tech stack, scale, and risk profile—from a single-service API to a distributed multi-tenant platform with cloud IaC, queues, and AI agents. Rather than running a rigid script, Open Security Agent follows a six-phase adaptive workflow that discovers the architecture first, selects targeted verification playbooks from the knowledge base, iteratively tests hypotheses across layers, and drives verified remediation.

## Phase 0 — Software discovery and stack fingerprinting

Before hunting for bugs, inventory the repository and supplied artifacts:

1. **Stack and entry points**: languages, frameworks, package manifests, HTTP/REST/GraphQL/gRPC/WebSocket routers, CLI commands, scheduled jobs, queue consumers, webhooks, and AI/MCP tools.
2. **Data and authority**: databases, ORMs, caches, object stores, auth/OIDC providers, session stores, secrets handling, and cloud/Kubernetes/IaC manifests.
3. **Scope and ledger**: initialize a coverage ledger recording the exact git revision, in-scope components, and explicit exclusions or unavailable runtime environments.

## Phase 1 — Trust-boundary mapping and threat modeling

Map actors (anonymous, authenticated user, tenant admin, staff, service worker, external webhook, LLM agent), high-value assets, and every trust boundary. Apply STRIDE and check for systemic architectural anti-patterns: confused deputy, split-brain authorization, fail-open defaults, ambient authority, and missing defense-in-depth.

## Phase 2 — Adaptive playbook selection

Query the local catalog (`python3 -m open_security_agent search ...`) for only the domains matching the discovered stack:

- **Web & Frontend**: SQLi, XSS, SSRF, Path Traversal/Upload, Command/Code Injection, Deserialization/Prototype Pollution, SSTI, XXE, NoSQL/LDAP/ORM, CORS/CSRF/CSP/postMessage, Open Redirect, HTTP Cache/Smuggling.
- **APIs & Business Logic**: Tenant Isolation (BOLA/BFLA), OAuth/OIDC/JWT, Mass Assignment, Rate Limiting/ReDoS, GraphQL/gRPC/WebSockets, State Machines/Race Conditions (TOCTOU), Webhooks/Async Queues.
- **Auth & Data**: Password Hashing/MFA/Recovery, Database RLS & Least Privilege, PII/Logging/Error Hygiene, Cryptography/AEAD/KDF/PKI.
- **Infra, Cloud & Supply Chain**: Kubernetes/OCI/RBAC/NetworkPolicy, IAM/KMS/IaC/Serverless/Edge, CI/CD Triggers & Secrets, Dependency Confusion & SBOM/Provenance.
- **AI / LLM & Specialized**: Prompt Injection, RAG/Vector Isolation, MCP Tool Authority, LLM Output/Agency/Consumption, Mobile (Android/iOS), Binary/Memory, Networks/TLS/DNS.

## Phase 3 — Multi-layer hypothesis verification and adversarial challenge

Trace concrete data and authority flows from untrusted entry point → middleware → domain logic → persistence/egress → async workers. Record exact file/line or JSON pointer evidence. Hand each candidate finding to **Security Review** to challenge assumptions, inspect downstream controls, and return `supported`, `contradicted`, or `unresolved`.

## Phase 4 — Systemic control design and detection engineering

For every supported finding, **Yellow Team** defines the business invariant, fixes architectural root causes (preferring boundary-level repairs over local patches), and writes an ADR. In parallel, **Blue Team** defines the detection contract, required audit signals, and response ownership.

## Phase 5 — Minimal remediation and regression coverage

**Security Builder** implements the approved fix in a reviewable diff and adds narrowly scoped defensive regression tests (allowed, denied, and edge-case fixtures) using the project's normal test suite.

## Phase 6 — Independent retest, rollout and developer guidance

**Purple Team** verifies the before/after checkpoints and telemetry coverage on the new revision; **Green Team** plans safe rollout, monitoring, and rollback; **Orange Team** produces reusable PR review guidance; and **Red Team** delivers the final prioritized ledger with residual risks and any remaining runtime gaps.

## Primary references

- [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Web Security Testing Guide](https://wstg.owasp.org/)
- [NIST SSDF SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final)
