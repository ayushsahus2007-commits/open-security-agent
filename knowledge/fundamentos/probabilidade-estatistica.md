---
id: "fundamentos-probabilidade-estatistica"
title: "Prevalência, precisão e incerteza em detecção"
domain: "fundamentos"
subdomain: "probabilidade-estatistica"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/61/r3/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.661431+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["deteccao-detection-contract"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "7637f60028627dade4393d861002733ac4f4a91ad57f5c5ed40a54a48b98afbb"
---
# Prevalência, precisão e incerteza em detecção

## Modelo e invariantes

Para prevalência p, sensibilidade s e taxa de falso positivo f, PPV = ps / (ps + (1-p)f). Com p=0,001, s=0,95 e f=0,01, o valor é cerca de 8,7%. Uma taxa baixa de falsos positivos pode gerar grande volume em população rara.

## Fronteira de confiança e interpretação

Separe positivos esperados, ingestão elegível, alertas e confirmação. Estime métricas por corte temporal, fonte e versão e examine variação por família, pois amostras correlacionadas reduzem o tamanho efetivo.

## Validação com evidência sintética

Use contagem sintética de TP, FP e FN com e sem eventos perdidos na ingestão. Calcule o efeito sobre precisão, recall e carga de triagem. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [Aplicação à segurança](../deteccao/detection-contract.md)
