---
id: "apis-isolamento-tenant"
title: "Autorização por objeto, função e tenant em APIs"
domain: "apis"
subdomain: "isolamento-tenant"
source_id: "owasp-api"
source_url: "https://owasp.org/API-Security/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-oauth-oidc"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "04dc5d015ec247042be73a2262dc41ced7992eb85c651e488514c6a5fe4c457e"
---
# Autorização por objeto, função e tenant em APIs

## Resumo técnico e arquitetura

O gateway autentica, a aplicação decide por ação e objeto, e o armazenamento precisa manter o escopo em joins, caches, conexões e jobs. Subscriptions mantêm sessão além de uma requisição.

## Pré-requisitos

Colete o esquema REST, GraphQL, gRPC ou WebSocket, papéis, resolvers, filas e regras de isolamento. Identifique caminhos síncronos e assíncronos.

## Invariantes e fronteiras de confiança

A chave efetiva é principal × tenant × ação × objeto. O tenant deriva de contexto verificado. Idempotência precisa ser vinculada a ator, operação e escopo. Campos sensíveis têm autorização específica.

## Classes de falhas, evidências e falsos positivos

Resolvers, loaders, métodos alternativos, batch e reuso de conexão podem ignorar escopo. Quota apenas por IP distorce abuso atrás de NAT. Um 404 pode mascarar política desejada.

## Avaliação autorizada e interpretação das evidências

Monte matriz offline de dois tenants e papéis com fixtures. Compare inexistência, falta de permissão, update parcial e exportação. Correlacione query, policy decision e resultado sem dados reais.

## Mitigação, impacto contextual e reteste

Use autorização central com políticas por objeto, chave de cache com escopo, restrições de armazenamento e quota por dimensões adequadas. Invalide subscriptions após mudança de autorização. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

A resposta HTTP isolada pouco informa sobre efeitos assíncronos. Deduplicação depende do armazenamento e da semântica do contrato.

## Referências primárias

- [Referência principal](https://owasp.org/API-Security/)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc8725.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc8705.html)
- [Referência complementar](https://openid.net/specs/openid-connect-core-1_0.html)

## Documento relacionado

- [OAuth 2.0, OIDC, JWT e vínculo de tokens](oauth-oidc.md)
