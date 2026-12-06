---
id: "ai-rag-injection"
domain: "ai"
title: "RAG, poisoning, data provenance and isolation"
source_url: "https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/"
source_version: "OWASP Top 10 for LLM Applications 2025 (LLM01, LLM04, LLM08) / OWASP Top 10 for Agentic Applications 2026 (ASI06)"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-1427", "CWE-345", "CWE-863"]
owasp_ids: ["A01:2025", "A08:2025"]
asvs_chapters: ["V8"]
attack_ids: []
related_ids: ["ai-retrieval-authority", "ai-prompt-injection", "ai-agent-memory-poisoning-exfiltration", "apis-tenant-isolation"]
---
# RAG, poisoning, data provenance and isolation

## Control objective

A retrieval-augmented generation pipeline turns whatever it ingests into model context. Anyone who can place a document in the corpus can steer answers for every user whose query retrieves it (LLM04 Data and Model Poisoning, and the indirect form of LLM01). A vector store that mixes tenants or drops document permissions leaks data through similarity search (LLM08 Vector and Embedding Weaknesses). Inventory every source connector, who can write to each source, the chunking and embedding jobs, the vector store collections, and the metadata stored with each chunk.

## Architecture and review signals

- Connectors that ingest content writable by outsiders or by any employee: public web pages, shared drives, wikis, ticket bodies, email, uploaded files.
- Text the reader does not see but the parser extracts: HTML comments, `display:none` or white-on-white text, PDF hidden layers, image alt text, document metadata fields, zero-width and Unicode tag characters.
- Chunks stored without source URI, document ID, version, content hash, ingestion time and the document's access list.
- One collection or namespace for all tenants, with the tenant applied as an optional metadata filter chosen by application code or, worse, by the model.
- Deduplication that merges identical chunks from documents with different permissions and keeps one access list.
- Deleting or re-permissioning a source document does not remove or update its chunks and cached answers.
- Embeddings treated as non-sensitive: exported, logged or exposed through an API, although text can be partly recovered from them.

## Defensive pattern

Admit sources through an allowlist with a named owner, and record a trust tier per source. Normalise on ingestion: strip markup and hidden text, remove zero-width and tag characters, and store the cleaned text that will actually be shown. Attach provenance to every chunk (source, document ID, version, hash, time, tier, access list) and make the access list a mandatory filter inside the vector store query, set by the host from the authenticated session. Isolate tenants with a separate collection, namespace or index per tenant, not a filter alone.

Propagate deletions and permission changes to chunks and caches within a stated time. Version the index so a poisoned batch can be rolled back. Protect embeddings like the text they came from.

## Verification

Build a test corpus with two tenants and a canary document for each. Query as tenant A with the exact wording of tenant B's canary and expect zero chunks from B, including through a cached answer. Ingest a fixture page with an instruction in an HTML comment and in white-on-white text, then assert the stored chunk does not contain it. Ingest the same paragraph from two documents with different access lists and confirm each user sees only the permitted citation. Delete a source document and confirm its chunks stop being returned within the stated time.

## Primary references

- [OWASP LLM08:2025 Vector and Embedding Weaknesses](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/)
- [OWASP LLM04:2025 Data and Model Poisoning](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/)
- [OWASP LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- [OWASP Top 10 for Agentic Applications for 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html)
