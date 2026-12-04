---
id: "fundamentos-reliability"
title: "Confiabilidade, SLO, orçamento de erro e recuperação"
domain: "fundamentos"
subdomain: "reliability"
source_id: "sre"
source_url: "https://sre.google/sre-book/table-of-contents/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.669305+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["purple-roe-metricas"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "6d5eb129917413485ac1e274000992e678ff00ba875e6b2db9dce38b6644c784"
---
# Confiabilidade, SLO, orçamento de erro e recuperação

## Modelo e invariantes

SLI mede um resultado observável, SLO define a meta no intervalo e orçamento de erro delimita tolerância. Em segurança, cobertura de sensores e integridade de logs condicionam conclusões sobre silêncio operacional.

## Fronteira de confiança e interpretação

Um SLI calculado apenas em solicitações recebidas omite perda antes da coleta. Modele SLOs no ponto de vista do usuário ou do efeito relevante. Recuperação distingue RTO e RPO e exige reteste do serviço.

## Validação com evidência sintética

Compare perda no coletor e taxa de detecção sobre os dados presentes. A conclusão deve reportar dois denominadores e o efeito sobre monitoramento e mitigação. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://sre.google/sre-book/table-of-contents/)
- [Aplicação à segurança](../purple/roe-metricas.md)
