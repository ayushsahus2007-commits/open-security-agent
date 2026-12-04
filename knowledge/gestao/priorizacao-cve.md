---
id: "gestao-priorizacao-cve"
title: "Priorização com CVE, CWE, CVSS, EPSS e KEV"
domain: "gestao"
subdomain: "priorizacao-cve"
source_id: "first"
source_url: "https://www.first.org/cvss/v4.0/specification-document"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["gestao-evidencia-relatorio"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "2d6b65378b967bba55750bcab58a99233b5e55d973873ea4ea61a09fccb00aa1"
---
# Priorização com CVE, CWE, CVSS, EPSS e KEV

## Resumo técnico e arquitetura

CVE identifica registro, CWE descreve classe de causa, CVSS expressa gravidade técnica, EPSS estima probabilidade conforme modelo e janela, KEV registra exploração conhecida no critério CISA.

## Pré-requisitos

Obtenha SBOM ou inventário, versão instalada, exposição, serviço, fontes de CVE, CVSS, EPSS, KEV e ações do fornecedor.

## Invariantes e fronteiras de confiança

Aplique primeiro verificação de produto e versão, depois contexto e prioridade. Registre origem e timestamp de cada sinal.

## Classes de falhas, evidências e falsos positivos

Versões backportadas, CPE amplo e conflitos entre CNA e enriquecimento confundem cobertura. EPSS varia no tempo e KEV não cobre todo evento no mundo.

## Avaliação autorizada e interpretação das evidências

Cruze dados sintéticos com inventário e confirme correção via release compatível e evidência local. Discuta risco de falso positivo e triagem de dado faltante.

## Mitigação, impacto contextual e reteste

Crie fila por prazo e contexto, registre exceção com responsável e prazo, e priorize cobertura de correção e mitigação de exposição. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

CVSS v3 e v4 usam métricas diferentes. Um prazo CISA tem aplicabilidade dependente do escopo administrativo.

## Referências primárias

- [Referência principal](https://www.first.org/cvss/v4.0/specification-document)
- [Referência complementar](https://www.first.org/epss/how-it-works.html)
- [Referência complementar](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## Documento relacionado

- [Relatórios de risco residual, retestes e métricas de cobertura](evidencia-relatorio.md)
