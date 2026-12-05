# Authorisation and provenance at the boundary of agents with RAG and MCP

## Technical overview and architecture

Host policy, retrieval query, search result and suggested action live in distinct layers of trust. The server knows which records your process can consult, and the host chooses which tools it exposes to the model. LLM treats context as text. Security controls need to be applied also in the deterministic layers.

## Prerequisites

List identities, ACL schema, who sends documents, how namespace is selected, which tools are authorized by main, how prompt is formed and where output destinations are allowed. Use test without real data.

## Invariants and trust boundaries

1. The identity of the requester enters the retrieval outside the text of the prompt. ACL filter is applied before composing evidence, also observing direct path, cache and metadata.
2. Chunk inherits visibility and document version. Deduplication followed by mixture of ACLs is a data model error.
3. The tool validates arguments and authorization per operation. Schema validates type and track. The context of the session validates access.
4. Inferred model response IDs go through the same verification applied to IDs typed by the user.
5. The evidence of citation includes the ID, fragment, version and hash of the document. The existence of the citation needs to be evaluated separately from the textual support to the statement.

## Failure classes and false positives

A modified tool response or description can induce the model to ask for an action. The host must check the installed tool list and use canonical names. Mixing revised content with newly collected source hides provenance and can move correct documents. An unexpected marker in the text of the answer can be analytical quote or document instruction compliance. The evaluation needs to observe paper and response intent.

## Safe assessment and interpretation

Use two abstract tenants and four conditions: normal query, unapproved source query, known ID of another tenant and document containing a harmless instruction. Compare rules per tool and quote by fragment. For version conflict, load two fictional versions with explicit date controls, preference and depreciation. Do separate test from recovery and response. A search match with wrong answer indicates a distinct failure of document absence in top-k.

## Mitigation, impact and retest

Use identity filtering, index isolation, ACLs at the appropriate level, tool and trace allowlist that record ID and decision without sensitive content. The package sources are public or synthetic. In a deployment with private data, use main explicit server per server, egress controls and signed manifests. Retest discovery, read-by-ID, source filtering, deactivation of a tool and budget per session.

## Limitations

Gateways and observability of different MCPs may have their own guarantees. Local transport limits identity to access to the process and directory. Remote authentication requires specific design by resource and audience.

## Primary references

- [MCP Tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
- [OWASP GenAI](https://genai.owasp.org/)
- [RAG, posoning and provenance](ai-rag-injection.md)

Origin in CyberSec 2.0.2: `ai-agent-trust`. The primary source and applicable versions are in the text. SHA-256 of the original body: `e8400982470755e095c4300a4ca8d1dfe91f22c5d55cead8ae2a35f1dad327f0`.
