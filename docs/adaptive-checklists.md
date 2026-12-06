# Stack-adaptive security verification checklists

Use these checklists **after Phase 0 Discovery** (`skills/cybersec-discovery`). Select every section that matches the target software's actual stack, trace each item from entry point to sink, query the listed catalog note for control details, and record reviewed/pending/out-of-scope evidence in the coverage ledger.

---

## 1. Architecture & trust boundaries (mandatory for every system)

- [ ] **Entry-point inventory**: every HTTP route, GraphQL resolver, gRPC method, WebSocket, webhook, cron job, queue consumer, CLI flag, and AI tool is listed with its authentication and authorization requirement.
- [ ] **Single authoritative policy boundary**: verify authorization is not duplicated inconsistently across REST, GraphQL, background jobs, admin routes, or direct DB clients (*split-brain authorization*).
- [ ] **Fail-closed defaults**: verify auth, RBAC/ABAC, feature flags, signature checks, and rate limiters deny access when a dependency times out or an environment variable is unset.
- [ ] **No confused deputy or ambient authority**: verify privileged workers, webhooks, and agents re-validate caller authority against the target resource instead of trusting caller-supplied IDs or ambient credentials.
- **Catalog queries**: `STRIDE threat modeling`, `policy adapters`, `tenant jobs`, `approval payroll`

---

## 2. Web applications & browser boundaries

- [ ] **Injection sinks (SQL / NoSQL / LDAP / ORM)**: verify parameterized queries, scalar type validation (no `$ne`/`$where` operator injection), and static allowlists for dynamic `ORDER BY` / `SELECT` identifiers.
- [ ] **OS command, argument & dynamic code execution**: verify zero `shell=True`, `eval`, `new Function`, or unvalidated CLI flags (check leading `-` argument injection and `--` separation).
- [ ] **Template & expression injection (SSTI / EL)**: verify user input is never compiled as template source (`render_template_string`, `ejs.render`, SpEL/OGNL).
- [ ] **Path traversal, Zip Slip & file uploads**: verify canonical path confinement (`resolve` + `is_relative_to`), symlink rejection, opaque storage keys, isolated upload domain, and `Content-Disposition: attachment` + `nosniff`.
- [ ] **Deserialization, XXE & unsafe parsers**: verify zero untrusted `pickle`/`yaml.load`/`ObjectInputStream`/`unserialize`, prototype-pollution guards (`__proto__`, `constructor`, `prototype`), and XML DTD/external entities disabled (`defusedxml` / `disallow-doctype-decl`).
- [ ] **XSS, CSP & DOM boundaries**: verify contextual autoescaping, zero unsanitized `dangerouslySetInnerHTML`/`v-html`/`innerHTML`, strict `Content-Security-Policy` (`script-src`, `frame-ancestors`), and exact `event.origin` checks on `postMessage`.
- [ ] **CORS, CSRF & Open Redirect**: verify exact-match CORS allowlist (never reflect `Origin` or trust `null` with credentials), anti-CSRF tokens + `SameSite` + `Sec-Fetch-Site` on cookie mutations, strict relative-path redirect parsing, and static `APP_BASE_URL` for email/reset links (never `Host`/`X-Forwarded-Host`).
- [ ] **SSRF & HTTP cache / request smuggling**: verify outbound URL fetchers resolve DNS once, block private/link-local/metadata IPs, and re-validate redirects; verify proxy/origin parser alignment and private cache headers (`Cache-Control: private, no-store`) on authenticated responses.
- **Catalog queries**: `SQL injection`, `XSS`, `SSRF`, `path traversal`, `command injection`, `prototype pollution`, `SSTI`, `XXE`, `CORS CSRF`, `open redirect`, `cache HTTP`

---

## 3. APIs, microservices & business logic

- [ ] **Object & function authorization (BOLA / BFLA / Tenant Isolation)**: verify every read/write/delete resolves the record within the authenticated principal's tenant and ownership scope at the persistence boundary.
- [ ] **Mass assignment & excessive data exposure**: verify strict input DTO allowlists (`extra="forbid"` / Zod / Pydantic) rejecting `role`, `is_admin`, `tenant_id`, `balance`; verify explicit output serializers instead of raw ORM entities.
- [ ] **API inventory & shadow routes**: verify no deprecated (`/v1/`, `/beta/`), debug, or internal routes remain exposed without current middleware.
- [ ] **GraphQL, gRPC & WebSockets**: verify GraphQL depth/alias/cost limits, disabled production introspection, per-field resolver authz; verify gRPC auth interceptors and disabled public reflection; verify WebSocket `Origin` validation (CSWSH) and per-frame/revocation checks.
- [ ] **Rate limiting, pagination & ReDoS**: verify server-side caps on `limit`, body size, decompression ratio, linear-time regexes, and per-account/per-tenant/per-IP throttling on auth, OTP, export, and expensive endpoints.
- [ ] **Business logic, state machines & race conditions (TOCTOU)**: verify atomic transactions (`SELECT ... FOR UPDATE` or conditional `UPDATE`), unique idempotency keys for payments/vouchers/credits, server-enforced workflow state transitions, and integer minor-unit/Decimal currency math with non-negative checks.
- [ ] **Inbound & outbound webhooks / async queues**: verify constant-time HMAC signature checks over raw bytes, bounded timestamp replay windows, event-ID deduplication, and SSRF-safe outbound delivery.
- **Catalog queries**: `tenant isolation`, `mass assignment`, `GraphQL WebSocket`, `rate limiting`, `TOCTOU race conditions`, `webhooks replay`

---

## 4. Authentication, sessions & identity

- [ ] **Password storage & brute-force defense**: verify Argon2id/scrypt (or parameterized bcrypt), per-account + per-IP throttling, and uniform error responses to prevent account enumeration.
- [ ] **OAuth 2.0, OIDC & JWT**: verify `alg` pinning (reject `none` and HS/RS confusion), `iss`/`aud`/`exp`/`nbf` validation, PKCE + `state`/`nonce` binding, exact `redirect_uri` matching, and revocation handling.
- [ ] **Account recovery, MFA & session lifecycle**: verify single-use high-entropy recovery tokens stored hashed, session ID rotation on login/privilege change, global session invalidation on password reset, and no MFA step-skipping.
- [ ] **Enterprise identity (AD / AD CS / Federation)**: verify least-privilege delegation graphs, certificate template governance, and phishing-resistant MFA enforcement.
- **Catalog queries**: `authentication MFA recovery`, `OIDC`, `sessions origin`, `AD CS`, `Active Directory`

---

## 5. Data, databases, privacy & cryptography

- [ ] **Database least privilege & Row-Level Security (RLS)**: verify runtime DB role is not superuser/`BYPASSRLS`, RLS is enabled and forced with both `USING` and `WITH CHECK`, and pooled connections use transaction-scoped `SET LOCAL`.
- [ ] **PII, logging hygiene & error handling**: verify secret/token/PII redaction in structured logs, generic client error messages with correlation IDs, disabled production debug pages/source maps, and backup encryption.
- [ ] **Cryptography & key management**: verify AEAD with unique nonces per key, modern KDFs, TLS 1.3/certificate validation, key rotation, and zero hardcoded secrets.
- [ ] **Post-quantum readiness & crypto-agility (baseline, required on every review)**: inventory asymmetric cryptography with `crypto-inventory`, confirm hybrid key exchange (`X25519MLKEM768` in TLS 1.3, `mlkem768x25519-sha256` in SSH) on endpoints that carry long-lived secrets, check that envelopes and tokens carry an algorithm identifier, and record a migration owner and date for each quantum-vulnerable signing root.
- **Catalog queries**: `row level security`, `PII logging error`, `nonce AEAD`, `PKI rotation`, `KMS`

---

## 6. Cloud, containers, Kubernetes & IaC

- [ ] **Kubernetes & OCI confinement**: verify non-root (`runAsNonRoot`), `privileged: false`, `allowPrivilegeEscalation: false`, read-only rootfs, dropped capabilities, strict RBAC, and default-deny `NetworkPolicy`.
- [ ] **Cloud IAM, IaC & serverless/edge**: verify least-privilege IAM (check effective policy + resource policies), blocked public storage/DBs, IMDSv2 enforced, stateless serverless handlers across warm invocations, and stripped untrusted internal headers at the edge.
- [ ] **Network & transport boundaries**: verify DNSSEC/segmentation, strict egress controls, and TLS/mTLS verification across internal hops.
- **Catalog queries**: `Kubernetes RBAC`, `OCI Pod`, `IAM multicloud`, `IaC serverless`, `TLS QUIC`, `DNSSEC`

---

## 7. Supply chain, dependencies & CI/CD

- [ ] **Dependencies & lockfiles**: verify frozen lockfiles with integrity hashes, scoped private registries (no dependency confusion), audited install scripts, and OSV/CVE triage with reachability + EPSS/KEV.
- [ ] **CI/CD triggers & secrets**: verify third-party GitHub Actions pinned to full 40-char commit SHAs, minimal `permissions:`, no untrusted checkout inside `pull_request_target`, no `${{ ... }}` shell interpolation of PR metadata, and SBOM/provenance generation.
- **Catalog queries**: `dependency confusion`, `CI secrets`, `SBOM provenance`, `CVSS EPSS KEV`

---

## 8. AI, LLM, RAG & MCP agents

- [ ] **Prompt injection & instruction/data separation**: verify retrieved documents, tool outputs, and user text are structurally separated from system instructions.
- [ ] **Output handling & excessive agency**: verify LLM output is encoded/validated before reaching HTML/SQL/shell/APIs, tools are read-only by default with strict schema allowlists, and destructive actions require human approval.
- [ ] **RAG/vector isolation, leakage & consumption**: verify tenant authorization filters before vector retrieval, zero secrets in system prompts, and hard caps on tokens, agent steps, and spend budgets.
- **Catalog queries**: `prompt injection`, `excessive agency LLM`, `RAG poisoning`, `MCP authorization`

---

## 9. Mobile, native binaries & OT/IoT (when applicable)

- [ ] **Mobile (Android / iOS)**: verify exported IPC/deep-link validation, Keychain/Keystore secret storage, certificate/transport policy, and WebView JavaScript bridge restrictions.
- [ ] **Binaries & memory safety**: verify ASLR, DEP/NX, stack canaries, CFI, bounds checks, and sanitizer/static-analysis coverage.
- [ ] **IoT / OT**: verify network segmentation, authenticated industrial protocols, and signed firmware verification.
- **Catalog queries**: `Android IPC`, `iOS Keychain`, `ASLR DEP CFI`, `Modbus OPC`, `WPA3 firmware`
