---
id: "fundamentos-sistemas-distribuidos"
title: "Sistemas distribuídos, causalidade e duplicidade"
domain: "fundamentos"
subdomain: "sistemas-distribuidos"
source_id: "lamport"
source_url: "https://lamport.azurewebsites.net/pubs/time-clocks.pdf"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.656487+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["forense-timeline"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "b72609c475b8ab72d5a55cce93e5821f43e4d940726a209a82ddb00287faade9"
---
# Sistemas distribuídos, causalidade e duplicidade

## Modelo e invariantes

Happens-before modela ordem causal parcial. Um relógio de parede pode divergir entre hosts, enquanto IDs de mensagens e sequências locais materializam arestas de causalidade. Retries sobre filas com entrega ao menos uma vez exigem semântica de idempotência.

## Fronteira de confiança e interpretação

Compare tempo de evento e ingestão. Não deduza unicidade de uma mensagem de sucesso. Verifique deduplicação, persistência, rollback e estado externo que não participa da transação.

## Validação com evidência sintética

Simule A enviar e B receber antes da gravação do relógio de A. A saída deve separar ordem causal da ordenação dos timestamps e registrar a janela de incerteza. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://lamport.azurewebsites.net/pubs/time-clocks.pdf)
- [Aplicação à segurança](../forense/timeline.md)
