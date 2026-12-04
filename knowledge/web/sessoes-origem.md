---
id: "web-sessoes-origem"
title: "Sessões, origem e fronteiras navegador-servidor"
domain: "web"
subdomain: "sessoes-origem"
source_id: "asvs"
source_url: "https://owasp.org/www-project-application-security-verification-standard/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["web-http-cache"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "22f816063b591e21a4d79c6e7d77e6e154524d3a59c466542b0e974c57e7b7bf"
---
# Sessões, origem e fronteiras navegador-servidor

## Resumo técnico e arquitetura

O navegador aplica política de origem, transporte, cookies e CSP. O backend aplica autorização, valida parâmetros e controla o egress. Parsers inserem dados em contextos SQL, HTML, URL e template distintos.

## Pré-requisitos

Inventarie identidade, cookies, CSP, CORS, renderização e funções que buscam URLs. Registre configuração por ambiente.

## Invariantes e fronteiras de confiança

Sessões precisam de renovação após alteração de privilégio. Cada sink exige parâmetro tipado ou encoding contextual. Fetches do backend exigem política de destinos aplicada também após resolução e redirect.

## Classes de falhas, evidências e falsos positivos

Cookie compartilhado entre subdomínios expande a fronteira. CSP Report-Only gera evidência de política observada. Transições check-then-write sem atomicidade enfraquecem regras de negócio.

## Avaliação autorizada e interpretação das evidências

Revise rotas e sinks em código próprio. Use entradas benignas, testes de matriz por perfil e transações concorrentes de fixtures para verificar limites de saldo ou quota.

## Mitigação, impacto contextual e reteste

Use APIs parametrizadas, cookies com escopo mínimo, validação de origem quando aplicável, egress controlado e restrições transacionais. Reteste mudança de sessão, timeout, concorrência e estados negados. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

CORS condiciona leitura entre origens e autorização permanece no servidor. CSP limita impacto de certas falhas. Verifique perfil real do navegador e efeitos de extensões.

## Referências primárias

- [Referência principal](https://owasp.org/www-project-application-security-verification-standard/)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc9110.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc6265.html)

## Documento relacionado

- [Consistência de HTTP, parsers e cache compartilhado](http-cache.md)
