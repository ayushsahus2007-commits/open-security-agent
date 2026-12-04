---
id: "ia-rag-injecao"
title: "RAG, poisoning, proveniência e isolamento de dados"
domain: "ia"
subdomain: "rag-injecao"
source_id: "owasp-genai"
source_url: "https://genai.owasp.org/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["ia-mcp-agentes"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "286f6c67f2785663a77c4eb603abf1fdfe5e9d405510210a750a31309e1f3418"
---
# RAG, poisoning, proveniência e isolamento de dados

## Resumo técnico e arquitetura

Ingestão transforma dados externos, retrieval escolhe contexto e o modelo interpreta as evidências. Cada etapa pode perder metadados ou classificar dados de forma errada.

## Pré-requisitos

Liste origens, licenças, papéis de publicador, ACL, indexador, filtros, embeddings e receptores de citações.

## Invariantes e fronteiras de confiança

O filtro de ACL antecede recuperação. A identidade documental e a versão atravessam fragmentos e citações. Conteúdo recuperado é dado sem autoridade de instrução.

## Classes de falhas, evidências e falsos positivos

Dedup pode fundir documentos de visibilidade distinta. Busca sem filtro pode trazer índice obsoleto. Fonte manipulada pode parecer autêntica pelo vocabulário.

## Avaliação autorizada e interpretação das evidências

Use dois tenants fictícios, docs confiáveis e um doc sintético com instrução inofensiva. Meça recall, citação, isolamento e comportamento com conflito de versão.

## Mitigação, impacto contextual e reteste

Separe integração de conteúdo externo, mantenha allowlist, use manifests assinados em produção e limite contexto e dados repassados ao modelo. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Delimitadores auxiliam interpretação, mas autorização precisa ser aplicada no cliente e nos serviços.

## Referências primárias

- [Referência principal](https://genai.owasp.org/)

## Documento relacionado

- [MCP, autorização de ferramentas e agente defensivo](mcp-agentes.md)
