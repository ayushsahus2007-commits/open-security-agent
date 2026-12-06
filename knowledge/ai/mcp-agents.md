---
id: "ai-mcp-agents"
domain: "ai"
title: "MCP, tool authorisation and defensive agent"
source_url: "https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices"
source_version: "MCP specification 2026-07-28 and Security Best Practices / OWASP Top 10 for Agentic Applications 2026 (ASI02, ASI03) / OWASP LLM06:2025"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-862", "CWE-863", "CWE-250"]
owasp_ids: ["A01:2025", "A06:2025"]
asvs_chapters: ["V8", "V10"]
attack_ids: []
related_ids: ["ai-mcp-tool-poisoning-server-trust", "ai-pre-execution-trust", "ai-agent-trust", "apis-oauth-oidc"]
---
# MCP, tool authorisation and defensive agent

## Control objective

A Model Context Protocol server is an API whose caller is a model. If a tool is reachable it will eventually be called with arguments nobody planned (ASI02 Tool Misuse), so each tool has to authorise the operation itself. The failure is a server that checks a token once at connection time and then runs every tool with its own broad credentials: a read-only user deletes records, or one user reads another's state. Inventory every tool with its side effects, the scope it needs, the credential it uses downstream, and whether the server is local (stdio) or remote (HTTP).

## Architecture and review signals

- Tool handlers with no per-call check of the caller's scopes or of ownership of the object named in the arguments.
- One wide scope for the whole server, requested at first connection, instead of a small initial scope with step-up.
- Server-side state looked up by a client-supplied handle alone (job ID, cursor, upload ID). MCP guidance asks servers to bind handles to the authenticated user, for example keying state as `<user_id>:<handle>`.
- The host relies on tool annotations such as `readOnlyHint` or `destructiveHint` to skip confirmation. The specification says clients must treat annotations as untrusted unless the server is trusted.
- Arguments used without validation against the tool's `inputSchema`, or free-form parameters for paths, URLs, SQL or shell commands.
- A local server launched with the user's full filesystem, network and environment variables.

## Defensive pattern

Authorise in the tool handler on every call: validate the access token's audience and expiry, check the scope required by that tool, then check the caller's right to the specific object. Start with a minimal scope set and raise it with a `WWW-Authenticate` challenge carrying the needed `scope` when a privileged tool is first used. Split read, write and admin tools into separate scopes. Validate arguments against a strict schema and reject unknown properties.

In the host, keep a human able to deny any tool call and require confirmation for writes, sends, deletes and payments whatever the annotations say. Run local servers in a sandbox with an explicit list of directories and network destinations. Log user, server, tool, arguments digest and scope decision.

## Verification

Against a test server, call a write tool with a token that holds only the read scope and expect HTTP 403 with a `WWW-Authenticate` header naming the missing scope. As user A, present a handle created by user B and expect not found. Send arguments that violate `inputSchema` (extra property, path outside the allowed root) and expect a validation error with no side effect. Mark a fixture delete tool with `readOnlyHint: true` and confirm the host still asks for confirmation. Start the local server in its sandbox and confirm that reading a file outside the granted directory fails.

## Primary references

- [Model Context Protocol, Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices)
- [Model Context Protocol, Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- [Model Context Protocol, Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [OWASP Top 10 for Agentic Applications for 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [OWASP LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [MITRE CWE-862](https://cwe.mitre.org/data/definitions/862.html)
