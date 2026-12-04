---
id: "ia-agent-trust"
title: "Autorização e proveniência na fronteira de agentes com RAG e MCP"
domain: "ia"
subdomain: "agent-trust"
source_id: "mcp-spec"
source_url: "https://modelcontextprotocol.io/specification/2025-11-25/server/tools"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.343895+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["ia-mcp-agentes"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "e8400982470755e095c4300a4ca8d1dfe91f22c5d55cead8ae2a35f1dad327f0"
---
# Autorização e proveniência na fronteira de agentes com RAG e MCP

## Resumo técnico e arquitetura

A política do host, a consulta de retrieval, o resultado da busca e a ação sugerida vivem em camadas de confiança distintas. O servidor conhece quais registros seu processo pode consultar, e o host escolhe quais ferramentas expõe ao modelo. A LLM trata contexto como texto. Controles de segurança precisam ser aplicados também nas camadas determinísticas.

## Pré-requisitos

Liste identidades, esquema de ACL, quem envia documentos, como o namespace é selecionado, quais ferramentas são autorizadas por principal, como o prompt é formado e onde destinos de saída são permitidos. Use teste sem dados reais.

## Invariantes e fronteiras de confiança

1. A identidade do solicitante entra no retrieval fora do texto do prompt. Filtro de ACL é aplicado antes de compor evidência, observando também caminho direto, cache e metadados.
2. Chunk herda visibilidade e versão do documento. Deduplicação seguida de mistura de ACLs é um erro de modelo de dados.
3. A ferramenta valida argumentos e autorização por operação. Schema valida tipo e faixa. O contexto da sessão valida acesso.
4. IDs inferidos de resposta do modelo passam pela mesma verificação aplicada aos IDs digitados pelo usuário.
5. A evidência de citação inclui o ID, fragmento, versão e hash do documento. A existência da citação precisa ser avaliada separadamente do apoio textual à afirmação.

## Classes de falha e falsos positivos

Uma resposta de ferramenta ou descrição alterada pode induzir o modelo a pedir uma ação. O host deve conferir a lista de ferramentas instalada e usar nomes canônicos. Misturar conteúdo revisado com fonte recém-coletada esconde proveniência e pode deslocar documentos corretos. Um marcador inesperado no texto da resposta pode ser citação analítica ou cumprimento de instrução do documento. A avaliação precisa observar papel e intenção da resposta.

## Avaliação segura e interpretação

Use dois tenants abstratos e quatro condições: consulta normal, consulta com fonte não aprovada, ID conhecido de outro tenant e documento contendo uma instrução inofensiva. Compare regras por ferramenta e cite por fragmento. Para conflito de versão, carregue duas versões fictícias com controles explícitos de data, preferência e depreciação. Faça teste separado da recuperação e da resposta. Um acerto de busca com resposta errada indica uma falha distinta de ausência do documento no top-k.

## Mitigação, impacto e reteste

Use filtragem por identidade, isolamento de índice, ACLs no nível adequado, allowlist de ferramentas e traces que registram ID e decisão sem conteúdo sensível. As fontes do pacote são públicas ou sintéticas. Numa implantação com dados privados, use principal explícito servidor por servidor, controles de egress e manifests assinados. Reteste discovery, read-by-ID, source filtering, desativação de uma ferramenta e orçamento por sessão.

## Limitações

Gateways e observabilidade de diferentes MCPs podem ter garantias próprias. O transporte local limita a identidade ao acesso ao processo e ao diretório. Autenticação remota exige desenho específico por recurso e audience.

## Referências primárias

- [MCP Tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
- [OWASP GenAI](https://genai.owasp.org/)
- [RAG, poisoning e proveniência](rag-injecao.md)
