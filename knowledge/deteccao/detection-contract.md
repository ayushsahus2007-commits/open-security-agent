---
id: "deteccao-detection-contract"
title: "Contrato de detecção para regras SIEM portáveis"
domain: "deteccao"
subdomain: "detection-contract"
source_id: "sigma"
source_url: "https://github.com/SigmaHQ/sigma-specification"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.342987+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["deteccao-sigma-qualidade"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "dc790bde8b4879911705da13ab71db81b0ab3f3a9271df5b7e1bb009fda53900"
---
# Contrato de detecção para regras SIEM portáveis

## Resumo técnico e arquitetura

Trate uma regra como função sobre eventos normalizados e janela de tempo. Para reproduzir o resultado, registre o mapeamento de campos, versões do parser e backend, clock e deduplicação. O SOC precisa de métricas para aquisição, processamento, decisão e triagem, porque uma regra correta não compensa perda de eventos anterior ao mecanismo.

## Pré-requisitos

Obtenha um lote sintético com IDs de host, boot e evento, fonte, sequência, instante de ocorrência e ingestão. Declare precisão temporal, timezone, origem de cada relógio e duração da janela em UTC.

## Invariantes, fronteiras e hipóteses

- A conversão de Sigma precisa preservar os predicados aplicáveis incluindo ausência de campo e tipo de valor.
- Eventos atrasados entram conforme política de tempo de evento e watermark. Atraso após retenção gera cobertura parcial e precisa de contagem.
- O backend pode ter case sensitivity e semantics de escaping diferentes. Compare resultados por evento com a implementação de referência.
- Um evento duplicado pode ser coletado duas vezes ou ter ID reaproveitado por boot. Vincule dedup ao domínio de unicidade.
- Separe alerta entregue, alerta triado e causa confirmada. Cada estágio tem denominador próprio.

## Avaliação autorizada

Monte uma referência independente com pelo menos cinco categorias: evento positivo completo, negativo de atividade legítima, campos ausentes, evento atrasado e duplicado. Registre quais seriam elegíveis antes de enviar ao coletor. Compare o rótulo de referência, a avaliação offline do predicado, o resultado do backend e a saída de triagem. Se o rótulo positivo esperado ficou sem alerta, investigue primeiro perda do input, parser ou schema, depois janela, regra e entrega.

## Falsos positivos, impacto, mitigação e reteste

Um alerta verdadeiro segundo a regra pode ser falso segundo o uso operacional. Defina o alvo semântico antes de medir. Com classe positiva rara, a taxa de falsos positivos observada precisa ser lida junto com a prevalência e a carga de triagem. Mantenha detecção onde a observabilidade tem cobertura e explicite lacunas de sensor. Reteste com corpus independente e ameça controlada representada por eventos sintéticos. Delimite a validade pelo período, versão e população.

## Limitações

A fórmula recall = TP / (TP + FN) depende de rótulos, cobertura e elegibilidade. Se não houver positivos, indique métrica indefinida. Uma amostra pequena não sustenta inferência de desempenho em produção.

## Referências primárias

- [Sigma Specification](https://github.com/SigmaHQ/sigma-specification)
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [Qualidade de telemetria](sigma-qualidade.md)
