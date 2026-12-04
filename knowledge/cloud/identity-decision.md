---
id: "cloud-identity-decision"
title: "Reconstrução de uma decisão de IAM em nuvem"
domain: "cloud"
subdomain: "identity-decision"
source_id: "aws"
source_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.340842+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cloud-iam-multicloud"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "80ff0ed66af72ecfb30811907e13889d88cb048927f3c8b0a63b1cfe43eb351c"
---
# Reconstrução de uma decisão de IAM em nuvem

## Resumo técnico e arquitetura

Modele uma decisão como `principal, sessão, verbo, recurso, condições, instante`. O mesmo ARN ou e-mail exibido num log pode ser uma identidade estável, uma sessão temporária ou uma identidade interposta. O plano de controle e o plano de dados podem consultar autoridades diferentes. Uma decisão explicável preserva a cadeia até o recurso, o KMS e a fronteira de rede quando pertinentes.

## Pré-requisitos

Reúna configuração desejada, configuração efetiva no horário do evento, políticas de organização e recurso, logs, escopo de serviço e identidades delegadas. Capture origem e timestamp de cada exportação. Aplique redaction sobre identificadores reais antes de passar material para um LLM.

## Invariantes e fronteiras

1. Determine o principal efetivo e o caminho de delegação que resulta nele.
2. Avalie restrições organizacionais, identidade, sessão, recurso e condições conforme o provedor e serviço.
3. Agrupe documentos por conta, organização e classificação de recurso. Avalie KMS e recursos associados como decisões adicionais.
4. Registre qual conjunto de políticas está faltando e o impacto que isso tem na conclusão.

Em AWS, um explicit deny aplicável prevalece. A semântica de políticas de recurso depende de qual principal a declaração concede, inclusive se concede a uma sessão. AWS policy simulator e decisão real não têm cobertura idêntica. No Azure, verifique escopo, herança, deny assignments e a distinção entre actions e dataActions. No GCP, separe allow, deny, condicionais e políticas de acesso relevantes para o tipo de recurso.

## Evidência, avaliação segura e falsos positivos

Use uma tabela sintética com grant de leitura, limite por sessão, policy de recurso, key policy e evento do plano de dados. Registre os quatro cenários: autorizado com trilha; bloqueado explicitamente; bloqueado por condição; indeterminado por regra ausente. Compare o resultado com logs sintéticos e um snapshot exportado pelo dono. Um erro 403 pode resultar de policy, token expirado, contexto inadequado ou camada de rede do serviço. Um acesso bem-sucedido em console pode usar outra identidade ou endpoint. Nenhum desses sinais, isolado, fecha a causa raiz.

## Mitigação e reteste

Remova concessões desnecessárias de âmbito amplo e mantenha identidades dedicadas. Restrinja delegação por claims verificáveis e escopo do recurso. Registre e faça rollback controlado de mudanças de política, com evidência coletada antes e após propagação. Reteste a operação válida, outro recurso, principal revogado, fronteira de rede e acesso após rotação. Para cada linha, registre o serviço, versão de configuração, instante, decisão e referência ao log.

## Limitações

Políticas e ferramentas de análise cobrem serviços específicos. Logs incompletos podem apoiar constatação de ausência de telemetria, com autorização efetiva ainda indeterminada.

## Referências primárias

- [AWS IAM Policy Evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Azure RBAC](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview)
- [Google IAM overview](https://cloud.google.com/iam/docs/overview)
- [Visão de IAM multicloud](iam-multicloud.md)
