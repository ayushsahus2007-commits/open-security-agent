---
id: "fundamentos-sistemas-operacionais"
title: "Processos, proteção e políticas no sistema operacional"
domain: "fundamentos"
subdomain: "sistemas-operacionais"
source_id: "ostep"
source_url: "https://pages.cs.wisc.edu/~remzi/OSTEP/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.653228+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["sistemas-linux-confinamento"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "2619a474e7f79ebe77fc418c2cf078e5a4d5353a25a85d86e2b9701512037fe8"
---
# Processos, proteção e políticas no sistema operacional

## Modelo e invariantes

O SO separa processo, identidades, direitos de acesso e recursos persistentes. Um descritor aberto tem autoridade no próprio objeto. Revogar a política de abertura pode deixar um descritor já adquirido utilizável, conforme a implementação.

## Fronteira de confiança e interpretação

Distinguir posse de referência, namespace visível, direito solicitado, cache de autorização e decisão do LSM. Processos filhos podem herdar estado que a checagem superficial da configuração não mostra.

## Validação com evidência sintética

Compare snapshot pré e pós-reinício de um serviço de teste com descritores benignos. Identifique o que o output prova sobre o estado atual e o que depende da configuração de criação do processo. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://pages.cs.wisc.edu/~remzi/OSTEP/)
- [Aplicação à segurança](../sistemas/linux-confinamento.md)
