# Master security assessment roadmap

Open Security Agent is designed to assess any software project—from a small web app to a large distributed platform—without relying on brittle, one-size-fits-all scripts. Instead, agents follow an adaptive, evidence-led roadmap distributed across eight specialist roles and backed by the searchable knowledge catalog.

## End-to-end iterative workflow

```mermaid
flowchart TD
    P0["Phase 0: Discovery & Stack Fingerprinting (Red + cybersec-discovery)"] --> P1["Phase 1: Trust Boundaries & STRIDE Threat Model (Red + Yellow)"]
    P1 --> P2["Phase 2: Adaptive Playbook Selection from Knowledge Catalog"]
    P2 --> P3["Phase 3: Multi-Layer Trace & Hypothesis Verification (Red)"]
    P3 --> V["Adversarial Evidence Challenge (Security Review)"]
    V -->|"Unresolved / Need Deeper Trace"| P3
    V -->|"Supported Finding"| Y["Phase 4a: Systemic Control & ADR (Yellow)"]
    V -->|"Supported Finding"| B["Phase 4b: Detection Contract (Blue)"]
    Y --> F["Phase 5: Minimal Fix & Regression Tests (Security Builder)"]
    Y --> O["Developer PR Guidance (Orange)"]
    B --> G["Rollout & Rollback Runbook (Green)"]
    F --> P6["Phase 6: Independent Retest & Coverage Verdict (Purple)"]
    B --> P6
    P6 --> H["Final Prioritized Ledger & Residual Gaps (Red)"]
```

## Phase 0: Discovery and stack fingerprinting

Choose the [assessment mode](assessment-modes.md) and record which artifacts the owner supplied. Map the software before evaluating individual controls.

| Surface | What to inventory | Primary skill / catalog domain |
| --- | --- | --- |
| Languages & frameworks | Manifests, routers, ORMs, template engines, serialization libraries | `cybersec-discovery`, `web`, `apis` |
| Auth & identity | Login, MFA, OAuth/OIDC/JWT, sessions, password reset, RBAC/ABAC | `identity`, `apis`, `web` |
| Data & storage | SQL/NoSQL schemas, RLS policies, caches, object storage, backups, logs | `data`, `cryptography`, `cloud` |
| Async & integrations | Queues, cron/workers, inbound/outbound webhooks, third-party APIs | `apis`, `architecture` |
| Cloud, containers & IaC | Dockerfiles, Kubernetes manifests, Terraform/Helm, serverless/edge | `cybersec-infrastructure`, `cloud`, `containers`, `networking`, `systems` |
| CI/CD & dependencies | Lockfiles, build scripts, GitHub Actions, SBOMs, secrets handling | `cybersec-dependencies`, `supply-chain` |
| AI / LLM & MCP | Prompts, RAG/vector stores, tool definitions, output rendering, budgets | `cybersec-ai-mcp`, `ai` |

## Cybersecurity review domains

Each area below maps to searchable notes in `knowledge/` and `architecture/` aligned with **OWASP ASVS 5.0**, **MITRE CWE Top 25 (2025)**, **OWASP API Security Top 10 (2023)**, **OWASP LLM Top 10 (2025)**, and **NIST SSDF**:

1. **Architecture & Threat Modeling**: STRIDE, trust boundaries, confused deputy, split-brain authorization, fail-open defaults, policy adapters, tenant job isolation, approval independence.
2. **Injection & Parsing**: SQLi, NoSQL/LDAP/ORM injection, OS command & argument injection, dynamic code/eval, SSTI & expression language, XXE & unsafe XML/SVG/PDF/CSV parsers, insecure deserialization & prototype pollution.
3. **Web & Browser Boundaries**: XSS & safe rendering, CSRF, CORS misconfiguration, clickjacking/CSP, `postMessage`, session/cookie origin boundaries, open redirect & URL parser differentials, HTTP cache & request smuggling/desync, path traversal, Zip Slip & file upload confinement.
4. **APIs & Business Logic**: BOLA/IDOR, BFLA, multi-tenant isolation under concurrency/pooling, mass assignment & excessive data exposure, API inventory drift, GraphQL/gRPC/WebSocket security, rate limiting/pagination/ReDoS/resource exhaustion, state-machine skipping, race conditions (TOCTOU), idempotency, inbound/outbound webhooks.
5. **Authentication & Identity**: Password hashing (Argon2id/scrypt), MFA & WebAuthn/Passkeys, account recovery/reset poisoning, session rotation/revocation, OAuth 2.0/OIDC/JWT validation, Active Directory privilege graphs & AD CS federation.
6. **Data, Privacy & Cryptography**: Database least privilege & Row-Level Security (RLS), PII/secret redaction in logs, error handling & debug exposure, AEAD/nonce state contracts, KDFs, PKI & key rotation, and, as a baseline on every review, a cryptographic inventory with post-quantum readiness (ML-KEM, ML-DSA, hybrid key exchange, crypto-agility).
7. **Cloud, Containers & Infrastructure**: Effective IAM (AWS/Azure/GCP), KMS & storage isolation, IaC (Terraform/Helm/CloudFormation) & serverless/edge state isolation, OCI/Kubernetes Pod confinement, RBAC & NetworkPolicy, Linux/Windows privilege boundaries, TLS 1.3/QUIC, DNSSEC & network segmentation.
8. **Supply Chain & CI/CD**: Dependency confusion, typosquatting, lockfile integrity, CI trigger injection (`pull_request_target`, SHA pinning), secret lifecycle, SBOM & provenance.
9. **AI, LLM & Agent Security**: Direct/indirect prompt injection, RAG poisoning & vector tenant isolation, MCP tool authority, improper output handling, excessive agency, system prompt leakage, sensitive data disclosure, unbounded consumption.
10. **Specialized & Operational Assurance**: Mobile (Android/iOS), binary/memory mitigations (ASLR/DEP/CFI), IoT/OT, malware static/sandbox triage, detection contracts & Sigma quality, forensics/chain of custody, ATT&CK/D3FEND mapping, vulnerability triage (CVSS/EPSS/KEV), and before/after regression retesting.

## Multi-layer iterative review discipline

- **Layer 1 (Architecture)**: Check whether the design itself makes a vulnerability possible (for example, authorization enforced only at the UI or split across routes).
- **Layer 2 (Code & Data Flow)**: Trace untrusted input and principal authority from entry point to sink, including async workers, caches, and retries.
- **Layer 3 (Configuration & Infrastructure)**: Compare declared manifests, env defaults, and IaC against effective runtime policy.
- **Layer 4 (Verification & Retest)**: Prove every finding with reproducible evidence (file/line, JSON pointer, SHA-256, benign regression fixture), challenge it via **Security Review**, fix it via **Security Builder**, and retest before/after via **Purple Team**.

See [Stack-adaptive verification checklists](adaptive-checklists.md) for concrete, stack-specific verification lists and catalog queries, and see [Defensive coverage map](defensive-coverage.md) and [Evidence contract](finding-schema.md) for ledger validation and scanner normalization commands.
