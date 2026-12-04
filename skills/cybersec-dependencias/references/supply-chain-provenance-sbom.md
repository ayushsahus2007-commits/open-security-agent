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

- [Isolamento em CI/CD e ciclo de vida de segredos](supply-chain-ci-segredos.md)

Origem no pacote CyberSec 2.0.2: `supply-chain-provenance-sbom`. A fonte primária e versões aplicáveis constam no texto. SHA-256 do corpo de origem: `aace85f4c7164b78f8d975904ee6e83b27f2ea639a789516b525cff03804f35f`.
