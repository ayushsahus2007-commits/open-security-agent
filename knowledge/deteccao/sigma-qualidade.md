---
id: "deteccao-sigma-qualidade"
title: "Sigma, SIEM e qualidade de telemetria"
domain: "deteccao"
subdomain: "sigma-qualidade"
source_id: "sigma"
source_url: "https://github.com/SigmaHQ/sigma-specification"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["deteccao-resposta-edr"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "2b5614b37aa252f84f632dac5dcc2611e96f885f9dbc9ea73e7397284201af5d"
---
# Sigma, SIEM e qualidade de telemetria

## Resumo técnico e arquitetura

Sensores enviam eventos ao coletor, que normaliza e entrega ao mecanismo de detecção. Sigma formaliza seleção, condição e partes do contrato; conversão materializa consulta específica.

## Pré-requisitos

Inventarie logsource, campos reais, transformações, timezone, versões do backend, retenção e características de eventos legítimos.

## Invariantes e fronteiras de confiança

Campos e tipos precisam corresponder à logsource. Null, campo ausente e string vazia merecem testes separados. Timestamp de evento e ingestão têm papéis diferentes.

## Classes de falhas, evidências e falsos positivos

Atraso, duplicidade, parser inconsistente e processo administrativo legítimo geram alertas enganosos. Mudança de backend altera equivalência da consulta.

## Avaliação autorizada e interpretação das evidências

Teste regra com eventos sintéticos positivos, negativos, duplicados e atrasados. Compare consulta convertida e predicado conceitual. Divulgue matriz de confusão observada.

## Mitigação, impacto contextual e reteste

Versione mappings e regras, meça perda de eventos e ajuste janelas pelo atraso real. Reteste com amostra legítima independente e preserve trilha. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Precisão agregada depende da prevalência. Ausência de alerta exige comprovação de ingestão e cobertura.

## Referências primárias

- [Referência principal](https://github.com/SigmaHQ/sigma-specification)

## Documento relacionado

- [Triagem, contenção, recuperação e cobertura de EDR](resposta-edr.md)
