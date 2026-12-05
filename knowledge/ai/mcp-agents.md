---
id: "ai-mcp-agents"
title: "MCP, tool authorisation and defensive agent"
domain: "ai"
subdomain: "mcp-agents"
source_id: "mcp-spec"
source_url: "https://modelcontextprotocol.io/specification/2025-11-25/server/tools"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["ai-rag-injection"]
cwe_ids: ["CWE-862", "CWE-1427"]
attack_ids: []
language: "en"
sha256: "9ead1b871c6ed3fe3dc9e18ba325300a9366910b78639667f897a2f3eceda4a9"
---
# MCP, tool authorisation and defensive agent

## Technical overview and architecture

Host connects servers and decides tool exposure. Server implements resource authorization. Model proposes operations and receives answers with unreliable data.

## Prerequisites

Register client, transport, tools, credentials, access limits and scopes per operation.

## Invariants and trust boundaries

The tool reads by canonical ID and validates limits. In local transport, identity depends on the OS boundary. Remote requires credentials model and audit by resource.

## Failure classes, evidence, and false positives

Description, result and contained data may influence future calls. Server with excessive access may act as confused intermediate.

## Authorized assessment and evidence interpretation

Discovery test, schemas, invalid arguments, denied reading and chat with falsified tool response using harmless data.

## Mitigation, contextual impact, and retesting

Use less privilege, allowlist by tool, logs without sensitive content and process isolation. Retest denials and budget. Evaluate the impact by asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

MCP support in a host does not imply support in the supplier's chat. Transport and authorization policies need to be checked by the published review.

## Primary references

- [Primary reference](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

## Related article

- [RAG, poisoning, data provenance and isolation](rag-injection.md)
