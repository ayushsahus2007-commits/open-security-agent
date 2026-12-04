---
id: "forense-timeline"
title: "Cronologia de disco, memória e registros"
domain: "forense"
subdomain: "timeline"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/86/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["forense-custodia"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "e4133b25cdc04647390fed15a29d70f82d705b1028e6ac5fa0ff1ab665a9cdf0"
---
# Cronologia de disco, memória e registros

## Resumo técnico e arquitetura

A linha do tempo integra tempos de criação, escrita, evento e ingestão, amarrados a contexto. Memória revela estado no instante de aquisição.

## Pré-requisitos

Identifique fontes, formatos, unidade, clock offset, boot IDs e coleta de memória ou disco de prova.

## Invariantes e fronteiras de confiança

Registre timestamp bruto e normalizado, offset e confiança. Relações de ordem só são fortes com consistência temporal ou causalidade explícita.

## Classes de falhas, evidências e falsos positivos

TZ local, skew, replay e latência de ingestão podem produzir ordens equivocadas. PID pode ser reutilizado após encerramento.

## Avaliação autorizada e interpretação das evidências

Compare eventos fictícios por host, boot, PID, sequência e timeout. Use intervalos de incerteza quando relógios não forem comparáveis.

## Mitigação, impacto contextual e reteste

Sincronize relógios, preserve séries e enriqueça com IDs estáveis. Reteste observabilidade com atraso conhecido e origem controlada. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

A ausência de artefato pode resultar de coleta parcial. Trate conclusões negativas como condicionais à cobertura.

## Referências primárias

- [Referência principal](https://csrc.nist.gov/pubs/sp/800/86/final)

## Documento relacionado

- [Cadeia de custódia, integridade e derivados forenses](custodia.md)
