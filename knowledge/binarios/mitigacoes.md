---
id: "binarios-mitigacoes"
title: "ASLR, DEP, CFI e evidência de mitigação em execução"
domain: "binarios"
subdomain: "mitigacoes"
source_id: "microsoft"
source_url: "https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["binarios-formatos-abi"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "d99d207df5c83efb7d9f616ca01fb850f2b1c2f788321045b2da39c658698a11"
---
# ASLR, DEP, CFI e evidência de mitigação em execução

## Resumo técnico e arquitetura

ASLR randomiza posicionamento, DEP/NX limita execução de memória, CFI verifica destinos do controle indireto e shadow stack protege a integridade de retornos conforme plataforma.

## Pré-requisitos

Liste sistema, CPU, loader, bibliotecas, flags de compilação e política efetiva.

## Invariantes e fronteiras de confiança

O benefício depende do conjunto efetivo no processo, bibliotecas e hardware. Mitigações de build, loader e SO têm responsabilidades distintas.

## Classes de falhas, evidências e falsos positivos

Metadado de build pode sinalizar intenção sem enforcement. Compatibilidade com plugins pode exigir tratamento separado.

## Avaliação autorizada e interpretação das evidências

Compare análise estática de executável benigno e estado de proteção de processos de teste. Confirme configuração em versões e arquiteturas suportadas.

## Mitigação, impacto contextual e reteste

Habilite proteções aplicáveis, retire bibliotecas antigas e use testes de regressão de compatibilidade e cobertura. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Telemetria parcial não mede cobertura de cada módulo. Mitigações reduzem risco residual sem corrigir falhas de memória.

## Referências primárias

- [Referência principal](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)

## Documento relacionado

- [ELF, PE, Mach-O e fronteiras de ABI](formatos-abi.md)
