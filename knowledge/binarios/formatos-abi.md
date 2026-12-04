---
id: "binarios-formatos-abi"
title: "ELF, PE, Mach-O e fronteiras de ABI"
domain: "binarios"
subdomain: "formatos-abi"
source_id: "linux"
source_url: "https://docs.kernel.org/arch/x86/shstk.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["binarios-mitigacoes"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "2065e2481996b2cc4a9b2803bac079fe4721845e79d8bb57dde05378eb176f8e"
---
# ELF, PE, Mach-O e fronteiras de ABI

## Resumo técnico e arquitetura

ELF usa segments e sections, PE usa seu layout e diretórios, Mach-O usa load commands. ABI fixa chamada, registradores, alinhamento e representação de dados.

## Pré-requisitos

Registre arquitetura (x86-64/ARM64), toolchain, build ID, símbolos e configuração do loader de binários benignos.

## Invariantes e fronteiras de confiança

O parser deve aplicar limites de arquivo, alinhamento, overflow de offsets e distinção entre bytes em disco e em memória. Símbolos precisam corresponder ao mesmo build.

## Classes de falhas, evidências e falsos positivos

Arquivo truncado e parsing com endianness errado produzem estrutura aparente. Símbolos de versão diferente distorcem stack traces.

## Avaliação autorizada e interpretação das evidências

Compare metadados estáticos a mapeamentos de processo de um executável benigno. Trabalhe com offsets relativos, build IDs e funções pequenas de referência.

## Mitigação, impacto contextual e reteste

Valide limites de truncamento e ranges, use bibliotecas maduras e reteste arquivos íntegros e fixtures sem estrutura completa. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

A análise em uma arquitetura não comprova cobertura das demais. Verifique a ABI de cada plataforma.

## Referências primárias

- [Referência principal](https://docs.kernel.org/arch/x86/shstk.html)

## Documento relacionado

- [ASLR, DEP, CFI e evidência de mitigação em execução](mitigacoes.md)
