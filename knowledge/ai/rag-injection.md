---
id: "ai-rag-injection"
title: "RAG, poisoning, data provenance and isolation"
domain: "ai"
subdomain: "rag-injection"
source_id: "owasp-genai"
source_url: "https://genai.owasp.org/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["ai-mcp-agents"]
cwe_ids: ["CWE-1427"]
attack_ids: []
language: "en"
sha256: "a809544861e25e6802f85fce211901e6983b23bb6a7f904742300053b0761410"
---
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

- [MCP, tool authorisation and defensive agent](mcp-agents.md)
