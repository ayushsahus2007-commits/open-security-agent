---
id: "supply-chain-ci-segredos"
title: "Isolamento em CI/CD e ciclo de vida de segredos"
domain: "supply-chain"
subdomain: "ci-segredos"
source_id: "slsa"
source_url: "https://slsa.dev/spec/v1.2/requirements"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["supply-chain-provenance-sbom"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "51b5a1c5cd72eb8131277120b3a835bcae510035755638ed5620680e4928ce4c"
---
# Isolamento em CI/CD e ciclo de vida de segredos

## Resumo técnico e arquitetura

CI executa contribuições sob identidade própria. O plano de release deve separar revisão, build e promoção. Tokens federados vinculam credenciais ao contexto.

## Pré-requisitos

Mapeie runners, permissões de workflow, eventos, segredo de ambiente, dependências transitivas e publicação.

## Invariantes e fronteiras de confiança

Contribuição não revisada entra em ambiente sem segredos e com permissões mínimas. Promoção exige identidade, branch ou evento e condições coerentes.

## Classes de falhas, evidências e falsos positivos

Runner persistente pode carregar estado de outro job. Dependência de workflow por tag é mutável. Masking de log cobre padrões limitados.

## Avaliação autorizada e interpretação das evidências

Revise workflows exportados e tokens hipotéticos. Compare permissões de PR, branch, release e jobs de dependência com matriz de confiança.

## Mitigação, impacto contextual e reteste

Use runners efêmeros, identidades curtas, dependências fixas e promoção protegida. Reteste revogação e rotação sem segredos reais. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Runners próprios e hospedados têm limites distintos. Provenance depende da fronteira que controla execução e identidade.

## Referências primárias

- [Referência principal](https://slsa.dev/spec/v1.2/requirements)

## Documento relacionado

- [SBOM, provenance e promoção de artefatos](provenance-sbom.md)
