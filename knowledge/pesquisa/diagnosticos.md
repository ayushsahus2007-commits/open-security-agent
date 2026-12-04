---
id: "pesquisa-diagnosticos"
title: "Sanitizers, avisos estáticos e triagem de regressões"
domain: "pesquisa"
subdomain: "diagnosticos"
source_id: "linux"
source_url: "https://docs.kernel.org/dev-tools/kasan.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["pesquisa-causa-raiz"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "3cf6cd8e3b5d89faab3f8b2d0714ff5bc352c6e56868d5196215a32435092513"
---
# Sanitizers, avisos estáticos e triagem de regressões

## Resumo técnico e arquitetura

Instrumentação observa classes específicas de comportamento. Triagem cruza stack, módulo, linha, propriedade e estado do objeto.

## Pré-requisitos

Anote toolchain, revisão, configuração de instrumentação, build ID e data dos diagnósticos já disponíveis.

## Invariantes e fronteiras de confiança

Todo diagnóstico precisa estar associado a binário e símbolos correspondentes. Deduplicação deve preservar causas distintas com sintoma semelhante.

## Classes de falhas, evidências e falsos positivos

Stack após corrupção pode apontar para o efeito. Build instrumentado muda timing. Avisos estáticos podem explorar caminhos inalcançáveis segundo o contrato.

## Avaliação autorizada e interpretação das evidências

Compare diagnósticos fabricados e traces de testes regulares com símbolos correspondentes. Use tipos, ownership e revisão como evidência concorrente.

## Mitigação, impacto contextual e reteste

Corrija ownership, limites ou sincronização na origem, fortaleça interfaces e reexecute suíte de regressão com e sem instrumentação. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Cada sanitizer cobre classes restritas. Observações temporais variam por carga. Métricas de cobertura exigem configuração disponível.

## Referências primárias

- [Referência principal](https://docs.kernel.org/dev-tools/kasan.html)

## Documento relacionado

- [Revisão de código e análise de causa raiz para correção](causa-raiz.md)
