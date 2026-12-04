---
id: "fundamentos-matematica-discreta"
title: "Lógica discreta e especificação de políticas"
domain: "fundamentos"
subdomain: "matematica-discreta"
source_id: "mit-mcs"
source_url: "https://ocw.mit.edu/courses/6-042j-mathematics-for-computer-science-spring-2015/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.659585+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-tenant-isolation"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "f6d72cea3804d0d60a9a085bd04402e13c2a1a4deca82cecd09f1a6a195dd10b"
---
# Lógica discreta e especificação de políticas

## Modelo e invariantes

Modele autorização como predicado sobre conjuntos finitos de ator, ação, objeto e tenant. Equivalência entre duas políticas exige resultados iguais para o universo declarado. Contraexemplo a um universal é suficiente para refutar aquela formulação.

## Fronteira de confiança e interpretação

Revisões por amostra cobrem casos observados. A análise combinatória precisa indicar valor desconhecido, sem converter ausência de informação em negação automática. Negação e exceção precisam de precedência explícita.

## Validação com evidência sintética

Construa tabela 2 × 2 de objetos locais e atores de tenants sintéticos. Verifique a propriedade universal para todos os estados e identifique a parte do universo omitida. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://ocw.mit.edu/courses/6-042j-mathematics-for-computer-science-spring-2015/)
- [Aplicação à segurança](../apis/tenant-isolation.md)
