---
id: "fundamentos-hardware"
title: "Hardware, TLB, proteção de memória e isolamento"
domain: "fundamentos"
subdomain: "hardware"
source_id: "riscv"
source_url: "https://docs.riscv.org/reference/isa/priv/priv-index.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.667313+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["binarios-mitigacoes"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "484910c444f42daa7bfadbd8ad0b7edfc4fb330e9ee3f7bca48aeb2480c022f9"
---
# Hardware, TLB, proteção de memória e isolamento

## Modelo e invariantes

Tradução de endereços e direitos de página dependem de arquitetura, implementação, virtualização e gerenciamento do SO. TLB guarda traduções; mudanças de mapeamento exigem coerência conforme mecanismo documentado.

## Fronteira de confiança e interpretação

Compare arquitetura exposta ao guest com capacidades do host e estado efetivo. Registre por processador e build se NX e proteções de fluxo aplicam-se a módulos relevantes.

## Validação com evidência sintética

Uma VM de teste anuncia mitigação de memória no kernel, e um artefato falta no inventário. Distinguir CPUID, configuração e enforcement observado. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://docs.riscv.org/reference/isa/priv/priv-index.html)
- [Aplicação à segurança](../binarios/mitigacoes.md)
