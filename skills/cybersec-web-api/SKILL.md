---
name: cybersec-web-api
description: "Revisa segurança de aplicações web e APIs próprias. Use para autorização, autenticação, sessões, cookies, OAuth/OIDC, isolamento multi-tenant, filas e cache."
---

# Web api defensiva

Trabalhe com repositórios próprios ou autorizados, código local, configurações exportadas e evidência saneada. Limite a atividade a revisão defensiva, correções e testes locais de propriedades esperadas com dados fictícios. Use as permissões normais do cliente.

## Fluxo

1. Catalogue rotas, resolvers, jobs e serviços relevantes a partir do código. Trace cada operação da entrada ao acesso aos dados, preservando principal, tenant, ação e objeto.
2. Confira as decisões no servidor, os filtros na persistência e o vínculo de identidade em caches e jobs. Em login, separe emissão, renovação, revogação e validação de sessão ou token.
3. Cruze o código com configurações locais de cookies, CORS, CSP e CDN. Distinga intenção de configuração da versão efetivamente publicada.
4. Para a correção, use testes de contrato com perfis e objetos fictícios. Verifique ao menos um caso legítimo permitido e as negações esperadas, sem tráfego contra ambientes externos.

## Resultado

Para cada achado, registre evidência e localização, versão, propriedade afetada, impacto contextual, proposta de correção e critério de reteste. Separe observado, inferido e desconhecido. Indique testes que foram executados e resultados. Preserve dados sensíveis fora da saída. Use IDs de requisitos somente com versão e fonte verificadas.

## Referências sob demanda

Leia somente os documentos pertinentes à tarefa.

- [Isolamento multi-tenant sob concorrência, filas e pooling](references/apis-tenant-isolation.md)
- [Autorização por objeto, função e tenant em APIs](references/apis-isolamento-tenant.md)
- [OAuth 2.0, OIDC, JWT e vínculo de tokens](references/apis-oauth-oidc.md)
- [Sessões, origem e fronteiras navegador-servidor](references/web-sessoes-origem.md)
- [Consistência de HTTP, parsers e cache compartilhado](references/web-http-cache.md)
