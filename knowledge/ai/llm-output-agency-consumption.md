---
id: "ai-llm-output-agency-consumption"
domain: "ai"
title: "LLM output handling, excessive agency, data leakage and unbounded consumption"
source_url: "https://genai.owasp.org/llm-top-10/"
source_version: "OWASP Top 10 for LLM Applications 2025"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-74", "CWE-200", "CWE-400", "CWE-1427"]
owasp_ids: ["A01:2025", "A05:2025", "A06:2025"]
asvs_chapters: ["V1", "V2", "V8"]
attack_ids: []
related_ids: ["ai-prompt-injection", "ai-agent-trust", "ai-rag-injection"]
---
# LLM output handling, excessive agency, data leakage and unbounded consumption

## Control objective

Beyond prompt injection (LLM01), production AI features fail across the full OWASP LLM Top 10 (2025) lifecycle: Sensitive Information Disclosure (LLM02), Improper Output Handling (LLM05), Excessive Agency (LLM06), System Prompt Leakage (LLM07), Vector and Embedding Weaknesses (LLM08), and Unbounded Consumption (LLM10). Audit every model boundary as an untrusted component.

## Architecture and review signals

- Model outputs rendered directly as raw HTML/Markdown with unsafe HTML enabled, interpolated into SQL/shell/URL builders, or executed as code without downstream validation (LLM05).
- Tool-calling agents granted broad write/delete/payment/email permissions without per-action authorization, parameter allowlists, or human approval gates (LLM06).
- Secrets, internal API keys, or tenant-restricted policies placed inside system prompts (LLM07) or retrieved into shared vector indexes without per-tenant metadata filtering (LLM02, LLM08).
- LLM endpoints lacking per-user/per-tenant token budgets, max-output-token limits, loop/step caps, and concurrency throttling (LLM10).

## Defensive pattern

Treat every LLM response as untrusted user input: apply contextual output encoding in UIs and strict schema/parameter validation before passing model output to any database, API, or tool. Enforce least-privilege, read-only-by-default tool sets with explicit human-in-the-loop confirmation for destructive or external side effects. Never store secrets in system prompts; enforce tenant authorization before vector retrieval. Set hard caps on input length, output tokens, agent iterations, and spend budgets.

## Verification

Write tests passing synthetic untrusted model outputs containing HTML/script tags, SQL metacharacters, and unauthorized tool arguments through the application's post-processing layer and assert that encoding, schema rejection, and authorization gates hold. Verify vector retrieval tests enforce tenant isolation and budget middleware blocks excess token requests.

## Primary references

- [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/)
- [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html)
- [MITRE CWE-74](https://cwe.mitre.org/data/definitions/74.html)
