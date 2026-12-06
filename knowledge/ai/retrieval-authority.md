---
id: "ai-retrieval-authority"
title: "Retrieval authorization, citation integrity, and context boundaries"
domain: "ai"
source_url: "https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-862", "CWE-1427"]
owasp_ids: ["A01:2025", "A08:2025"]
asvs_chapters: ["V8"]
attack_ids: []
sha256: "e56a0db22528943cbbb8869a8bce29cf725c7d4bc3158cb1f7e064565e46f7fa"
---
# Retrieval authorization, citation integrity, and context boundaries

## Control objective

Retrieval-augmented generation has two separate decisions. The retrieval service controls which records the requester can see. The host controls actions taken from a generated response. Retrieved data, including repository notes and tool outputs, carries neither identity nor permissions.

## Verification

Check retrieval against two synthetic principals with the same search terms and different document permissions. Confirm that source filtering survives reranking, cache hits, and citation expansion. Remove access and verify the next request against the declared invalidation policy. Corrupt a catalog digest in a disposable test and require the context loader to fail closed. A dummy instruction in a retrieved record must not reach a privileged executor as an authorized command.

## Provenance and remediation

Keep corpus version, document ID, digest, section locator, and source attached to the quoted passage. Validate the quoted bytes against the local document before attaching context. Record missing sources explicitly and leave their conclusions unresolved. Evaluate retrieval coverage and stale-source failures independently of the model's writing quality.

## Primary reference

- [Project guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
