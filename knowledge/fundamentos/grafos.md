---
id: "fundamentos-grafos"
title: "Grafos, alcance transitivo e governança"
domain: "fundamentos"
subdomain: "grafos"
source_id: "mit-mcs"
source_url: "https://ocw.mit.edu/courses/6-042j-mathematics-for-computer-science-spring-2015/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.660572+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["identidade-ad-grafo"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "f69b8f51a23cecdf443495066dc91be8d548e97e57b4bebb52017ebd653194ec"
---
# Grafos, alcance transitivo e governança

## Modelo e invariantes

Modele identidade, role e recurso como vértices. Rotule arestas por ação, validade, versão e condições. Fecho transitivo identifica caminhos candidatos. Uma cadeia só é efetiva se as condições puderem coexistir no mesmo estado.

## Fronteira de confiança e interpretação

Uma aresta de administração potencial e uma aresta de leitura direta têm semânticas distintas. Um grafo stale pode esconder efeito de replicação ou revogação. Diferencie alcance possível e decisão confirmada.

## Validação com evidência sintética

Forneça um grafo ACL fictício com nesting e uma aresta vencida. Compare caminho observável e candidato, com prova curta ou dado faltante. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://ocw.mit.edu/courses/6-042j-mathematics-for-computer-science-spring-2015/)
- [Aplicação à segurança](../identidade/ad-grafo.md)
