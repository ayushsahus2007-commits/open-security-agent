---
name: cybersec-discovery
description: "Phase 0 discovery: inventory authorized software components and map trust boundaries, and select adaptive security review playbooks."
---

# Phase 0: Discovery, stack fingerprinting and adaptive roadmap

Run this skill first on any unfamiliar codebase (from a small service to a large monorepo) before auditing individual files.

For a fast, deterministic first pass, run `python3 -m open_security_agent assess --scope <repo> --out <folder outside the repo>`. It fingerprints the stack and writes candidate findings for access control, injection paths, cryptography, Kubernetes and agent configuration, with a findings report. Use its output to prioritise the steps below; confirm every candidate before reporting it.

1. **Fingerprint the software stack**: inspect package manifests (`package.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `pom.xml`, `Gemfile`), Dockerfiles, Kubernetes/Terraform/IaC configs, CI workflows (`.github/workflows/`), and framework entry points.
2. **Inventory declared entry points and data boundaries**:
   - External interfaces: HTTP/REST routes, GraphQL schemas, gRPC `.proto` definitions, WebSocket handlers, webhooks, file upload endpoints, CLI args, and AI/MCP tools.
   - Authority & state: auth middleware, OAuth/OIDC/JWT handlers, session stores, RBAC/ABAC/RLS policies, databases, caches, queues, and outbound HTTP clients.
   - Operational surface: secrets loading, logging/error handlers, build pipelines, and deployment manifests.
3. **Build the trust-boundary map and STRIDE threat model**: identify actors, privilege levels, sensitive assets, and systemic architectural risks (confused deputy, split-brain authorization, fail-open defaults, ambient authority).
4. **Select adaptive playbooks from the catalog**: run `python3 -m open_security_agent list` or `search` for each discovered domain (`web`, `apis`, `identity`, `data`, `cloud`, `containers`, `supply-chain`, `ai`, `cryptography`, `mobile`, `networking`, `systems`, `offensive`) then load the specialist skill that covers it: `cybersec-web-api` (web, APIs, authentication and sessions), `cybersec-infrastructure` (cloud, containers, networking, systems, cryptography and secrets), `cybersec-dependencies` (supply chain), `cybersec-ai-mcp` (AI and agents), `cybersec-offensive` (authorized penetration-testing methodology, with detection and mitigation for each technique), `cybersec-architecture`, `cybersec-audit` and `cybersec-retest`. Domains with no dedicated skill, such as `data`, `mobile`, `iot-ot`, `binaries` and `forensics`, are read from the catalog with `retrieve --domain <name>`.
5. **Inventory cryptography on every review**: run `python3 -m open_security_agent crypto-inventory <file> --scope <dir>` on TLS, SSH, token and key-handling configuration and code. Post-quantum readiness is a baseline area. Record it as reviewed or pending with a reason, never as out of scope by default.
6. **Initialize the coverage ledger**: record the exact git revision, every in-scope surface, and every `pending` or `out-of-scope` area with a clear reason. Never claim full coverage without evidence.

Use the owner-supplied black-box, gray-box, or white-box evidence. If available, use the CLI `assessment-plan` or MCP `assessment_plan` to turn the inventory into control objectives, cited context, and evidence gaps. Use `verify-assessment` or MCP `verify_assessment` to check cited evidence references. Keep unverified surfaces pending. Treat notes as background and validate properties against the reviewed artifacts.

## Reference material

- [Adaptive end-to-end assessment workflow](references/adaptive-assessment-workflow.md)
- [Threat modeling and architectural anti-patterns](references/threat-modeling-architecture-review.md)
