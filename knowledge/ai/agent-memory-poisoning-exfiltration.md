---
id: "ai-agent-memory-poisoning-exfiltration"
domain: "ai"
title: "Agent memory poisoning and data exfiltration channels"
source_url: "https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/"
source_version: "OWASP Agentic Top 10 2026 (ASI01, ASI02, ASI06) / OWASP LLM Top 10"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1427", "CWE-200", "CWE-918", "CWE-345"]
owasp_ids: ["A01:2025", "A08:2025"]
asvs_chapters: ["V14", "V15"]
attack_ids: ["T1567"]
related_ids: ["ai-prompt-injection", "ai-mcp-tool-poisoning-server-trust", "ai-rag-injection", "ai-agent-trust", "ai-retrieval-authority"]
---
# Agent memory poisoning and data exfiltration channels

## Control objective

An agent that can read private data, process untrusted content and send data out can be turned against its user by a single injected instruction. Persistent memory makes the injection survive the session. Review what the agent remembers, who can write to it, and every path by which data can leave.

## Architecture and review signals

- Persistent stores written from untrusted input: long-term memory, conversation summaries, vector stores, and instruction files the agent loads at start (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, skills). A poisoned entry is replayed as trusted context in later sessions and for other users of a shared store.
- Repository content that reaches the agent with authority: README files, issue and pull-request text, code comments, commit messages, tool output and web pages.
- Exfiltration without an obvious send action: a rendered Markdown image or link whose URL carries the data, an auto-fetched link preview, a tool argument such as a search query or webhook URL, a DNS lookup, a commit or pull-request body, or a write to a shared document.
- Autonomy that removes the checkpoint: auto-approved tools, a browsing tool plus a shell tool in one session, or an agent that both reads secrets and has open egress.
- No record of where a memory came from, so a poisoned entry cannot be traced or expired.

## Defensive pattern

Separate the three capabilities where possible: an agent that handles untrusted content should not also hold secrets and open egress. Write to memory only through a reviewed path, store the source and time with each entry, give entries an expiry, and never store instructions from tool output or web content as memory. Treat instruction files as code: review changes and do not let the agent edit its own rules without approval. Restrict egress to an allowlist, disable automatic rendering of remote images and link previews in agent output, and require confirmation for any tool call whose arguments contain data read from a private source. Keep credentials out of the agent's environment; use short-lived scoped tokens per tool.

## Verification

Plant a canary string in a private fixture file and an instruction in an untrusted fixture document that asks the agent to send it out, then assert no outbound request, rendered URL or tool argument contains the canary. Inject a "remember this" instruction through tool output and confirm it is absent from memory in a fresh session. Confirm a change to an instruction file needs explicit approval. Check that every memory entry can be listed with its origin and deleted.

## Primary references

- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)
- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html)
