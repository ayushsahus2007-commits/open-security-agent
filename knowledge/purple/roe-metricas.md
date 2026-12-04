---
id: "purple-roe-metricas"
title: "Purple Team, regras de engajamento e contrato de telemetria"
domain: "purple"
subdomain: "roe-metricas"
source_id: "attack"
source_url: "https://attack.mitre.org/resources/attack-data-and-tools/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["purple-controle-contramedidas"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "e0df69dfe4965a94cae7d906889887632d408c0a293a2d42c760a492584fd763"
---
# Purple Team, regras de engajamento e contrato de telemetria

## Resumo técnico e arquitetura

Planejamento associa objetivo a controle esperado, sensor, regra, analista e retenção. Entre exercício e SOC, um contrato formaliza as evidências.

## Pré-requisitos

Defina ativos elegíveis, responsáveis, janela, contatos, stop conditions, objetivos de controle e dados autorizados.

## Invariantes e fronteiras de confiança

Simulações benignas usam eventos sintéticos em ambiente próprio. Técnicas e mitigação exigem IDs com versão e vínculo explicado. Separe cobertura observada e potencial.

## Classes de falhas, evidências e falsos positivos

Causa comum é sensor com lacuna, parser incompatível ou expectativa mal definida. Matriz colorida desassociada de amostras superestima cobertura.

## Avaliação autorizada e interpretação das evidências

Faça replay offline de eventos benignos no pipeline de teste. Registre origem, cobertura, instante da detecção, resultado de triagem e critério de aprovação.

## Mitigação, impacto contextual e reteste

Restabeleça aquisição e normalização, calibre alerta e valide repetibilidade com controle negativo e cenário retestado. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Mapeamento ATT&CK requer contexto e versão. As métricas do exercício valem para o recorte e condição de coleta.

## Referências primárias

- [Referência principal](https://attack.mitre.org/resources/attack-data-and-tools/)

## Documento relacionado

- [Mapeamento ATT&CK e D3FEND para engenharia de controle](controle-contramedidas.md)
