---
id: "apis-oauth-oidc"
title: "OAuth 2.0, OIDC, JWT e vínculo de tokens"
domain: "apis"
subdomain: "oauth-oidc"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc9700.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-isolamento-tenant"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "4ca1a5e4a0e49a36ee5638f87543eb4bd55d3be790bcde2991a4a9e124eefb71"
---
# OAuth 2.0, OIDC, JWT e vínculo de tokens

## Resumo técnico e arquitetura

OAuth delega acesso e OIDC acrescenta identidade. Tokens podem ser opacos ou JWT. O resource server associa decisão a audiência, escopo e contexto do emissor. mTLS oferece vínculo a certificado quando adotado.

## Pré-requisitos

Identifique issuer, clientes públicos e confidenciais, redirect URIs, resource servers, JWKS, fluxos e objetivos de token.

## Invariantes e fronteiras de confiança

A validação usa lista de algoritmos, chave ligada ao issuer, audiência, validade e tipo esperado. Redirects devem corresponder ao registro. PKCE liga o código ao cliente. Rotação de JWKS precisa de janela planejada.

## Classes de falhas, evidências e falsos positivos

ID token usado como access token, confusão de audiência e relógio fora de sincronia podem quebrar a autorização. Cabeçalho kid sozinho é insuficiente para escolher uma origem de chaves.

## Avaliação autorizada e interpretação das evidências

Com chaves e emissor sintéticos, teste aceitação de claims válidas, expiração, audience diferente, tipo diferente e rotação controlada. Registre apenas erro classificado e identificador fictício.

## Mitigação, impacto contextual e reteste

Use políticas separadas por tipo de token, metadata previamente confiada, proteção de refresh token e validação adequada a público ou confidencial. Reteste retry e rotação sem registrar tokens. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

RFC 9700 é BCP, RFC 8725 trata JWT e RFC 8705 trata OAuth mTLS. Distingua expiração local de divergência de configuração.

## Referências primárias

- [Referência principal](https://www.rfc-editor.org/rfc/rfc9700.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc8725.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc8705.html)
- [Referência complementar](https://openid.net/specs/openid-connect-core-1_0.html)

## Documento relacionado

- [Autorização por objeto, função e tenant em APIs](isolamento-tenant.md)
