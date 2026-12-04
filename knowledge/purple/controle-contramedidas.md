---
id: "purple-controle-contramedidas"
title: "Mapeamento ATT&CK e D3FEND para engenharia de controle"
domain: "purple"
subdomain: "controle-contramedidas"
source_id: "d3fend"
source_url: "https://d3fend.mitre.org/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["purple-roe-metricas"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "bf9e935e13cbb6818a291a0c497264706f63051e2eedf1a108cd5a824c40309c"
---
# Mapeamento ATT&CK e D3FEND para engenharia de controle

## Resumo técnico e arquitetura

ATT&CK organiza comportamento adversário. D3FEND organiza contramedidas e artefatos digitais. Camada de defesa liga controle, implementação e observabilidade.

## Pré-requisitos

Obtenha objetivos de cobertura e inventário de contramedidas, componentes e fontes de dados.

## Invariantes e fronteiras de confiança

Relação taxonômica é hipótese, com validação por telemetria observada e negativo. Preserve versões, IDs e granularidade.

## Classes de falhas, evidências e falsos positivos

Mapeamentos em nível de tática podem esconder subcomportamentos. Controle instalado sem cobertura de logs tem efetividade incerta.

## Avaliação autorizada e interpretação das evidências

Use matriz sintética de evidências. Diferencie evento esperado, alerta, ação humana e evidência de contenção.

## Mitigação, impacto contextual e reteste

Defina métrica com denominador, por exemplo casos elegíveis com sensor, regra e triagem verificáveis. Reteste após revisão de parser. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Conformidade ou presença de ferramenta é uma evidência parcial. Exclusões devem permanecer no denominador ou ter justificativa explícita.

## Referências primárias

- [Referência principal](https://d3fend.mitre.org/)

## Documento relacionado

- [Purple Team, regras de engajamento e contrato de telemetria](roe-metricas.md)
