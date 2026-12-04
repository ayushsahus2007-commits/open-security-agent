# MCP, tool authorisation and defensive agent

## Technical overview and architecture

 Host connects servers and decides tool exposure. Server implements resource authorization. Model proposes operations and receives answers with unreliable data.

## Prerequisites

 Register client, transport, tools, credentials, access limits and scopes per operation.

## Invariants and trust boundaries

The tool reads by canonical ID and validates limits. In local transport, identity depends on the OS border. Remote requires credentials model and audit by resource.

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

- [RAG, poisoning, data provenance and isolation](ia-rag-injecao.md)

Origin in CyberSec 2.0.2: `ia-mcp-agentes`. The primary source and applicable versions are in the text. SHA-256 of the original body: `33786ba4c365e9db52ebd3283c83346550394a536c628a51bb02f68caaba04ba`.
