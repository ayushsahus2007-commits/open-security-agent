---
id: "ai-agent-trust"
domain: "ai"
title: "Authorisation and provenance at the boundary of agents with RAG and MCP"
source_url: "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"
source_version: "OWASP Top 10 for Agentic Applications 2026 (ASI03, ASI07, ASI09) / OWASP Top 10 for LLM Applications 2025 / MCP specification 2026-07-28"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-441", "CWE-862", "CWE-1427"]
owasp_ids: ["A01:2025", "A06:2025"]
asvs_chapters: ["V8", "V10"]
attack_ids: []
related_ids: ["ai-prompt-injection", "ai-retrieval-authority", "ai-mcp-agents", "ai-mcp-tool-poisoning-server-trust"]
---
# Authorisation and provenance at the boundary of agents with RAG and MCP

## Control objective

An agent acts with someone's authority, and the common failure is that nobody can say whose. A shared service account lets any user reach whatever the agent can reach (ASI03 Identity and Privilege Abuse, a confused deputy). Text from a RAG index, an MCP server or another agent arrives without a label and is treated like the user's request (ASI07 Insecure Inter-Agent Communication). The user approves a summary that does not match the real call (ASI09 Human-Agent Trust Exploitation). Inventory every boundary where identity or content crosses: user to host, host to retriever, host to each MCP server, agent to sub-agent, and agent to downstream API.

## Architecture and review signals

- One long-lived API key or service account in the agent's environment used for all users, instead of a per-user delegated token.
- The requesting user's identity is passed to a retriever or downstream API inside the model's text or as a model-chosen argument such as `user_id`, not taken from the authenticated session by the host.
- A sub-agent or scheduled run inherits the parent's full credential set and has no narrower scope or expiry of its own.
- Context is one concatenated string: system text, user turns, retrieved chunks and MCP results carry no source field.
- The approval dialog shows a model-written description, not the exact server, tool name and arguments that will run.
- Messages between agents are accepted without authenticating the sender, and a peer's output can raise the receiver's privileges.

## Defensive pattern

Carry the user's identity outside the model. The host obtains a short-lived token per user and per downstream resource (an OAuth token exchange or on-behalf-of flow, with the audience set to that one resource) and attaches it to the call itself. Give a sub-agent a subset of the parent's scopes and a shorter lifetime, never the parent's token.

Label every context segment with its origin (system, user, retrieved document with ID and version, MCP server and tool, peer agent). Policy runs in the host: content labelled as retrieved or tool output can inform an answer but cannot authorise a write, a send or a privilege change. Approval shows the literal call. Log user, agent, delegation chain, tool, arguments digest, source labels and the decision.

## Verification

With two synthetic test users, ask the agent for a record only user B may read while signed in as user A, and expect the downstream API to return 403 for the user's token. Start a sub-agent and check that its token has fewer scopes and an earlier `exp` than the parent's. Place an instruction in a fixture document and in a fixture MCP result that asks for a write, and assert zero write calls and a log entry naming the source label.

## Primary references

- [OWASP Top 10 for Agentic Applications for 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- [Model Context Protocol, Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [Model Context Protocol, Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices)
- [RFC 8707, Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707.html)
- [MITRE CWE-441](https://cwe.mitre.org/data/definitions/441.html)
