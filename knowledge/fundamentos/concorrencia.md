---
id: "fundamentos-concorrencia"
title: "Concorrência, linearização e retestes de atomicidade"
domain: "fundamentos"
subdomain: "concorrencia"
source_id: "herlihy"
source_url: "https://doi.org/10.1145/78969.78972"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.665117+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["web-sessoes-origem"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "2c55e6ecd31d8829fb7e4bd2303de8d721aa2e8ec64ad613353aabaf3e39e361"
---
# Concorrência, linearização e retestes de atomicidade

## Modelo e invariantes

Linearizabilidade compara operações concorrentes a uma ordem sequencial que respeita a ordem real de operações não sobrepostas. Isolamento transacional, idempotência e atomicidade de escrita podem ter alcances distintos.

## Fronteira de confiança e interpretação

Uma checagem seguida de escrita em processos distintos não forma operação atômica por si só. O teste exige feeds com timestamps, resultado, restrições e efeitos duráveis. Corrida rara requer desenho de reprodutibilidade pelo contrato.

## Validação com evidência sintética

Use saldo sintético e duas solicitações legítimas concorrentes. O resultado precisa preservar o invariante em commit, rollback e retry. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://doi.org/10.1145/78969.78972)
- [Aplicação à segurança](../web/sessoes-origem.md)
