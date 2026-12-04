# Armazenamento, KMS, rede privada e tenant em nuvem

## Resumo técnico e arquitetura

Endpoints privados controlam caminho. Identidades de workload, recurso e KMS controlam operação e uso da chave. Criptografia por envelope separa data key e wrapping key.

## Pré-requisitos

Mapeie buckets, endpoints privados, chaves, CMKs, service accounts, backups e audit logs por plano.

## Invariantes e fronteiras de confiança

A leitura precisa de autorização de dados e de chave conforme integração. Backup e restore preservam tenant. Políticas de logging cobrem data plane e control plane relevantes.

## Classes de falhas, evidências e falsos positivos

Objeto protegido no endpoint principal pode ter outro caminho de acesso. Restore pode perder metadados de tenant. Ausência de log pode indicar categoria desabilitada.

## Avaliação autorizada e interpretação das evidências

Compare fixtures de policy e acesso do mesmo objeto pelo caminho normal e de recuperação. Revise uso KMS por versão, principal e request ID fictício.

## Mitigação, impacto contextual e reteste

Separe chaves por fronteira relevante, restrinja IAM, force caminhos de rede definidos e habilite data access logs adequados. Reteste recuperação e revogação. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Endpoint privado não define autorização do objeto. Latência de logs ou replicação afeta conclusões.

## Referências primárias

- [Referência principal](https://cloud.google.com/iam/docs/workload-identity-federation)
- [Referência complementar](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview)
- [Referência complementar](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)

## Documento relacionado

- IAM efetivo em AWS, Azure e GCP

Origem no pacote CyberSec 2.0.2: `cloud-chaves-dados`. A fonte primária e versões aplicáveis constam no texto. SHA-256 do corpo de origem: `3fa73f94cc7188faedd422f0609618552cf13a6acc123eb86fb4c1318b6561eb`.
