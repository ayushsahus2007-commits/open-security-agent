---
id: "supply-chain-provenance-sbom"
title: "SBOM, provenance e promoção de artefatos"
domain: "supply-chain"
subdomain: "provenance-sbom"
source_id: "slsa"
source_url: "https://slsa.dev/spec/v1.2/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["supply-chain-ci-segredos"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "aace85f4c7164b78f8d975904ee6e83b27f2ea639a789516b525cff03804f35f"
---
# SBOM, provenance e promoção de artefatos

## Resumo técnico e arquitetura

SBOM inventaria componentes, provenance descreve origem e processo de build e assinatura protege autenticidade do documento e sua associação ao artefato.

## Pré-requisitos

Colete digest, commit, build, identidade do builder, attestations, SBOM e política de promoção.

## Invariantes e fronteiras de confiança

Verificação precisa ligar subject digest, identidade de assinatura, builder permitido, release e política. SBOM precisa corresponder ao artefato distribuído.

## Classes de falhas, evidências e falsos positivos

Tag mutável, provenance de outro digest e dependência transitiva ausente quebram a cadeia. Scanner pode confundir nome, versão ou ecossistema.

## Avaliação autorizada e interpretação das evidências

Valide fixtures de attestations com digest igual e diferente e política de trust sintética. Compare SBOM com lockfile e metadados do binário empacotado.

## Mitigação, impacto contextual e reteste

Promova por digest, bloqueie ausência de evidência exigida e compare release com o build autorizado. Mantenha exceções com prazo e trilha. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Uma assinatura válida prova controle da chave de assinatura. Validade do builder e escopo da autorização dependem da política verificada.

## Referências primárias

- [Referência principal](https://slsa.dev/spec/v1.2/)

## Documento relacionado

- [Isolamento em CI/CD e ciclo de vida de segredos](ci-segredos.md)
