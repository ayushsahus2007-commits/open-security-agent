---
id: "cloud-iam-multicloud"
title: "IAM efetivo em AWS, Azure e GCP"
domain: "cloud"
subdomain: "iam-multicloud"
source_id: "aws"
source_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cloud-chaves-dados"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "a177b84c4878bde0f268ce40a0baf06986bf7f00fef5e211ed8cb2038aca93de"
---
# IAM efetivo em AWS, Azure e GCP

## Resumo técnico e arquitetura

AWS combina políticas e limites conforme principal e sessão. Azure RBAC avalia atribuição no escopo e condições. GCP combina hierarquia, allow, deny e condições aplicáveis.

## Pré-requisitos

Exporte políticas de identidade, recurso, organização, sessão, federação, escopo e logs. Separe contas, projetos, subscriptions e organizações.

## Invariantes e fronteiras de confiança

A decisão tem principal, ação, recurso, condição e contexto. Caminhos de impersonation e workload identity precisam de sujeito e audiência explícitos.

## Classes de falhas, evidências e falsos positivos

Role ampla ou associação em escopo pai expande alcance. Simulador pode divergir da execução por contexto, políticas indisponíveis ou evolução da propagação.

## Avaliação autorizada e interpretação das evidências

Faça avaliação de snapshots offline e pareie com logs de decisões simuladas. Contraste principal humano, workload e recurso cross-account em fixtures.

## Mitigação, impacto contextual e reteste

Reduza grants, use identidade federada de curta duração, separe controle e dados e monitore alterações. Reteste allow e deny em cada fronteira. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Modelos dos provedores diferem e requerem referência vigente. Uma política de organização limita eficácia de grants conforme serviço e configuração.

## Referências primárias

- [Referência principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [Referência complementar](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview)
- [Referência complementar](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)

## Documento relacionado

- [Armazenamento, KMS, rede privada e tenant em nuvem](chaves-dados.md)
