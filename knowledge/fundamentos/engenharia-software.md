---
id: "fundamentos-engenharia-software"
title: "Engenharia de software e contratos de mudança"
domain: "fundamentos"
subdomain: "engenharia-software"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/218/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.668345+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["pesquisa-causa-raiz"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "62ff85808198e3e477d9fda134becdb044688882319e39d17937b112f5d4d0b1"
---
# Engenharia de software e contratos de mudança

## Modelo e invariantes

Requirements devem descrever propriedade verificável, caveats de ambiente e critério de aceite. Supply chain preserva relação entre demanda, revisão, build verificável e workload efetivamente publicado.

## Fronteira de confiança e interpretação

Revisão de código, análise de dependência e teste validam camadas diferentes. Uma correção parcial pode tratar apenas um chamador. A evidência precisa recuperar build, casos e data de teste.

## Validação com evidência sintética

Use diff de biblioteca sintética compartilhada por HTTP e worker. Verifique que a propriedade é exercida nos dois caminhos e que a versão do runtime corresponde à release. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://csrc.nist.gov/pubs/sp/800/218/final)
- [Aplicação à segurança](../pesquisa/causa-raiz.md)
