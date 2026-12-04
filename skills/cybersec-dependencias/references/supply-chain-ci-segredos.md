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

- [SBOM, provenance e promoção de artefatos](supply-chain-provenance-sbom.md)

Origem no pacote CyberSec 2.0.2: `supply-chain-ci-segredos`. A fonte primária e versões aplicáveis constam no texto. SHA-256 do corpo de origem: `51b5a1c5cd72eb8131277120b3a835bcae510035755638ed5620680e4928ce4c`.
