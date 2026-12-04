# RAG, poisoning, data provenance and isolation

## Technical overview and architecture

Ingestion transforms external data, retrieval chooses context and the model interprets evidence. Each step may lose metadata or classify data wrongly.

## Prerequisites

 List origins, licenses, publisher papers, ACL, indexer, filters, embeddings and citation recipients.

## Invariants and trust boundaries

The ACL filter precedes recovery. Documentary identity and version cross fragments and citations. Recovered content is given without instruction authority.

## Failure classes, evidence, and false positives

Dedup can merge documents of distinct visibility. Search without filter can bring obsolete index. Manipulated font may seem authentic by vocabulary.

## Authorized assessment and evidence interpretation

Use two fictitious tenants, reliable docs and a synthetic doc with harmless instruction. Measure recall, citation, isolation and behavior with version conflict.

## Mitigation, contextual impact, and retesting

 Separate integration of external content, maintain allowlist, use signed manifestations in production and context limit and data passed on to the model. Evaluate the impact by the asset, effective authority and the observable condition described in the analysis.

## Limitations and open questions

Delimiters help interpretation, but authorization needs to be applied to the customer and services.

## Primary references

- [Primary reference](https://genai.owasp.org/)

## Related article

- [MCP, tool authorisation and defensive agent](ia-mcp-agentes.md)

Origin in CyberSec 2.0.2: `ia-rag-injecao`. The primary source and applicable versions are in the text. SHA-256 of the original body: `286f6c67f2785663a77c4eb603abf1fdfe5e9d405510210a750a31309e1f3418`.
