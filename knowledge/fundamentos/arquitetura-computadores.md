---
id: "fundamentos-arquitetura-computadores"
title: "Arquitetura de computadores e fronteiras de execução"
domain: "fundamentos"
subdomain: "arquitetura-computadores"
source_id: "riscv"
source_url: "https://docs.riscv.org/reference/isa/priv/priv-index.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:38:21.651663+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["binarios-mitigacoes"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "9189eefad9e1cae9e419fdd30ffdcb786cf4edee24dd0a51eab23a3986771747"
---
# Arquitetura de computadores e fronteiras de execução

## Modelo e invariantes

O contrato entre aplicação, ISA e sistema inclui modos de privilégio, traps e acesso a memória. Um processo controla argumentos da syscall. O kernel controla retorno, permissões e mapeamento. Caches e predição introduzem estado microarquitetural além do estado arquitetural documentado.

## Fronteira de confiança e interpretação

Compare exceção registrada, modo de origem e modo de destino. Separe isolamento funcional de compartilhamento físico. Uma operação proibida por política pode ainda deixar observações diferentes nos limites de medição, dependendo do hardware.

## Validação com evidência sintética

Use dados sintéticos de fault em user mode e fault em área permitida. Peça ao avaliador indicação de causa, evidência e camada. Homologue pelo modelo da CPU, revisão de microcode e configuração do kernel. Registre entradas, versão do ambiente, resultados esperados, observados e limitações da amostra.

## Referências

- [Fonte primária](https://docs.riscv.org/reference/isa/priv/priv-index.html)
- [Aplicação à segurança](../binarios/mitigacoes.md)
