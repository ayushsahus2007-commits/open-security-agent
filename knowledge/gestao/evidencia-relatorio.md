---
id: "gestao-evidencia-relatorio"
title: "Relatórios de risco residual, retestes e métricas de cobertura"
domain: "gestao"
subdomain: "evidencia-relatorio"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["gestao-priorizacao-cve"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "0a32481108661a31f56e8ea381636896f3fb5b3fc79e96c63effbfe158678ab6"
---
# Relatórios de risco residual, retestes e métricas de cobertura

## Resumo técnico e arquitetura

Um achado associa propriedade violada, evidência, impacto contextual, correção e teste de aceitação. Exceção registra decisão e validade.

## Pré-requisitos

Liste escopo, versões, donos, evidências, critérios de conclusão e janela de validação.

## Invariantes e fronteiras de confiança

A métrica precisa de denominador, classe de elegibilidade, janela e regra para casos inconclusivos. Cada reteste liga build, configuração e resultado.

## Classes de falhas, evidências e falsos positivos

Contagem de tickets fechados pode esconder regressões. Evidência de configuração indica intenção enquanto evidência de teste mede comportamento observado.

## Avaliação autorizada e interpretação das evidências

Use relatório sintético de dois ambientes, IDs de evidência e reteste positivo, negativo e incompleto. Diferencie estado observado e de manutenção.

## Mitigação, impacto contextual e reteste

Defina SLA, responsável, teste e critério de reabertura por achado. Versione decisão de risco e data de revisão. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Concluir risco reduzido exige evidência coerente com fronteiras e ameaças. Populações desconhecidas exigem cobertura indeterminada.

## Referências primárias

- [Referência principal](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
- [Referência complementar](https://www.first.org/epss/how-it-works.html)
- [Referência complementar](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## Documento relacionado

- [Priorização com CVE, CWE, CVSS, EPSS e KEV](priorizacao-cve.md)
