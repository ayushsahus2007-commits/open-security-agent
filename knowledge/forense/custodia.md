---
id: "forense-custodia"
title: "Cadeia de custódia, integridade e derivados forenses"
domain: "forense"
subdomain: "custodia"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/86/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["forense-timeline"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "1889e956dfb204d8123c66cf0701a723e1fa3b106bc8473f970e4fcd82a906b1"
---
# Cadeia de custódia, integridade e derivados forenses

## Resumo técnico e arquitetura

Aquisição cria original preservado, cópias de trabalho e derivados com hashes próprios. Custódia documenta transferências e condição.

## Pré-requisitos

Defina autoridade, escopo, fonte, operador, dispositivo, janela, timezone e metodologia de aquisição.

## Invariantes e fronteiras de confiança

Hash de original permanece verificável. Alterações geram derivado com ferramenta, versão e comando registrado sob política de dados. Autoridade e relógio têm trilhas distintas.

## Classes de falhas, evidências e falsos positivos

Aquisição ao vivo altera memória e alguns metadados do sistema. Escrita acidental, compressão e streams incompletos alteram hashes.

## Avaliação autorizada e interpretação das evidências

Use imagem e logs sintéticos, registre ingestão e compare hash em dois pontos. Valide dados truncados e processo de novo cálculo.

## Mitigação, impacto contextual e reteste

Use armazenamento controlado, registre parâmetros e restrinja acesso. Preserve original antes de transformar e reteste verificação dos derivados. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Hash confere identidade de bytes. Autenticidade da origem depende da cadeia de custódia.

## Referências primárias

- [Referência principal](https://csrc.nist.gov/pubs/sp/800/86/final)

## Documento relacionado

- [Cronologia de disco, memória e registros](timeline.md)
