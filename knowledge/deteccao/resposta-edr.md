---
id: "deteccao-resposta-edr"
title: "Triagem, contenção, recuperação e cobertura de EDR"
domain: "deteccao"
subdomain: "resposta-edr"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/61/r3/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["deteccao-sigma-qualidade"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "4efca3002d1d8da389b859528296b4397b46870b836e47f26dd242785fa747af"
---
# Triagem, contenção, recuperação e cobertura de EDR

## Resumo técnico e arquitetura

Triagem converte alerta em hipótese, contenção reduz impacto e recuperação verifica serviço e estado de segurança. EDR fornece observações restritas ao que coletou.

## Pré-requisitos

Levante sensores, equipe responsável, SLA, impacto do serviço, telemetria de identidade e critérios de incidente.

## Invariantes e fronteiras de confiança

Cada ação precisa de proprietário, condição de disparo, evidência e registro. Dados do EDR, SIEM e identidade precisam de referência temporal e de host.

## Classes de falhas, evidências e falsos positivos

Serviço de atualização pode gerar sinais comparáveis a incidente. Sensores ausentes em subset de endpoints criam falso negativo. Dedup incorreta pode fundir eventos.

## Avaliação autorizada e interpretação das evidências

Faça tabletop com eventos fictícios e registre a sequência de decisões, hipótese alternativa e dependências para recuperação.

## Mitigação, impacto contextual e reteste

Use contenção proporcional e procedimento de restauração testado. Meça tempo até evidência, tempo até triagem e qualidade de recuperação. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Desvio de relógio, retenção e gaps mudam a interpretação. NIST SP 800-61r3 vincula resposta ao CSF 2.0.

## Referências primárias

- [Referência principal](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

## Documento relacionado

- [Sigma, SIEM e qualidade de telemetria](sigma-qualidade.md)
