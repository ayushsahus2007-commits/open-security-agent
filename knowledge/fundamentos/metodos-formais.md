---
id: "fundamentos-metodos-formais"
title: "Métodos formais, segurança e vivacidade"
domain: "fundamentos"
subdomain: "metodos-formais"
source_id: "tla"
source_url: "https://lamport.azurewebsites.net/tla/tla.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.663360+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-tenant-isolation"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "d135e0c83e500f801b6708b43916f44be62d3594804255801a156b4e8cff2138"
---
# Métodos formais, segurança e vivacidade

## Modelo e invariantes

Safety proíbe estados indevidos. Liveness exige progresso sob hipóteses declaradas, como entrega eventual ou escalonamento justo. Um model checker enumera estados do modelo finito e exibe contraexemplo à propriedade.

## Fronteira de confiança e interpretação

Use atores pequenos, objetos finitos e falhas explícitas. Validação formal cobre o modelo e sua relação com implementação deve ser demonstrada. Limites de estado podem suprimir a situação relevante.

## Validação com evidência sintética

Modele obtenção de permissão, enfileiramento, revogação e consumo. Verifique que um job delegado sem autorização não entrega artefato e que uma tarefa válida pode progredir. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://lamport.azurewebsites.net/tla/tla.html)
- [Aplicação à segurança](../apis/tenant-isolation.md)
