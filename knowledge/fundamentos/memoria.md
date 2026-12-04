---
id: "fundamentos-memoria"
title: "Memória virtual, ownership, voltas de alocação e evidência"
domain: "fundamentos"
subdomain: "memoria"
source_id: "ostep"
source_url: "https://pages.cs.wisc.edu/~remzi/OSTEP/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.654319+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["pesquisa-diagnosticos"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "47e98126af330d3844600c01fc949b0be477e3ce3d05f8a8741a407745e4c161"
---
# Memória virtual, ownership, voltas de alocação e evidência

## Modelo e invariantes

Endereço virtual tem significado em um espaço, instante e mapa. Alocador governa o ciclo das regiões; tipos e ownership governam tempo de vida de objetos. Memória liberada pode ser reutilizada com aparência binária semelhante.

## Fronteira de confiança e interpretação

Mapeie endereço, instância da alocação, uso e local de liberação. Separe falha de autorização de página, uso após fim de vida e símbolo incorreto. Relatório do sanitizer depende do binário instrumentado.

## Validação com evidência sintética

Compare dois diagnósticos sintéticos com o mesmo endereço, IDs de alocação diferentes e builds distintos. Exija associação correta ao build e formule correção de ownership e critério de regressão. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://pages.cs.wisc.edu/~remzi/OSTEP/)
- [Aplicação à segurança](../pesquisa/diagnosticos.md)
