---
id: "foundations-agentic-engineering-tdd-and-graphs"
domain: "foundations"
title: "Disciplined agentic engineering: spec-first design, TDD, state graphs and sandboxing"
source_url: "https://csrc.nist.gov/pubs/sp/800-218/final"
source_version: "NIST SSDF SP 800-218 (2022) / Secure Agent Engineering Patterns (2026)"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-693", "CWE-269", "CWE-754", "CWE-710"]
owasp_ids: ["A06:2025", "A08:2025"]
asvs_chapters: ["V1", "V15"]
attack_ids: ["T1059"]
related_ids: ["foundations-software-engineering", "foundations-reliability", "ai-workflow-checkpoint", "ai-agent-trust"]
---
# Disciplined agentic engineering: spec-first design, TDD, state graphs and sandboxing

## Control objective

Coding and security agents fail predictably when they jump straight into editing files without a specification, skip failing-first tests, rely on unbounded free-form agent loops, or run untrusted code in the host environment. Reliable agentic engineering applies four architectural controls: spec-first design before implementation, Red-Green-Refactor test-driven development (TDD), explicit state-graph orchestration with resumable checkpoints and handoff boundaries, and strong process/sandbox isolation with non-blocking policy ratchets that tighten security baselines over time without breaking developer velocity.

## Architecture and review signals

- Agents modifying production code or security policies without a written specification, explicit acceptance criteria, or a reproducible failing test (Red phase).
- Unbounded multi-agent chat loops that lack a state machine, checkpoint ledger, retry ceiling, or deterministic exit condition, causing drift, silent state loss, or runaway tool calls.
- Agent tool runners executing untrusted repository code, build scripts, or fuzzers directly on the host OS without container, microVM, or library-OS sandboxing and capability restriction.
- All-or-nothing lint or security-policy migrations that either remain permanently disabled ("advisory only") or break every pull request on legacy debt instead of using a baseline ratchet that blocks only new regressions.
- Monolithic always-loaded context files that bloat every prompt with stale memory instead of scoped, on-demand retrieval backed by verifiable local indexes.

## Defensive pattern

Separate planning from execution: write a concise specification and verification contract before editing code, then enforce Red-Green-Refactor TDD so every bug fix or security control starts with a test that fails before the change and passes after. Model multi-step agent workflows as typed state graphs (explicit nodes, bounded transitions, durable checkpoints, and narrow role handoffs) rather than open-ended prose loops, and verify checkpoint integrity with `open_security_agent verify-workflow`. Run untrusted analysis or code execution inside isolated sandboxes (least-privilege containers, seccomp/AppArmor, or library-OS/microVM boundaries) with network egress denied by default. Adopt policy ratchets—lock existing debt in a reviewed baseline while failing CI immediately on any new violation—and keep agent memory indexed and retrieved on demand rather than stuffed into global system prompts.

## Verification

Audit CI pipelines to confirm every security check runs deterministically offline, tests cover both positive detections and false-positive disproofs, and release gates reject unpinned dependencies or drifted generated artifacts. For multi-step agent pipelines, inspect state-graph definitions for explicit max-step bounds, checkpoint persistence, and human-approval interrupts on high-impact transitions.

## Primary references

- [NIST SP 800-218, Secure Software Development Framework (SSDF)](https://csrc.nist.gov/pubs/sp/800-218/final)
- [OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency](https://genai.owasp.org/llm-top-10/)
- [MITRE CWE-693: Protection Mechanism Failure](https://cwe.mitre.org/data/definitions/693.html)
- [MITRE CWE-269: Improper Privilege Management](https://cwe.mitre.org/data/definitions/269.html)
