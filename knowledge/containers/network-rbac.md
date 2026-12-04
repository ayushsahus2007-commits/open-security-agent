---
id: "containers-network-rbac"
title: "Kubernetes NetworkPolicy, RBAC e identidade de serviço"
domain: "containers"
subdomain: "network-rbac"
source_id: "kubernetes"
source_url: "https://kubernetes.io/docs/concepts/services-networking/network-policies/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["containers-oci-k8s"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "e2529755c57cbd1e697bfb45a91e5e54b81fdc607d3c435640e1ba58e5fa0d3c"
---
# Kubernetes NetworkPolicy, RBAC e identidade de serviço

## Resumo técnico e arquitetura

RBAC decide verbos por recursos ou subresources. CNI aplica alcance de rede quando suporta NetworkPolicy. Tokens de serviço ligam identidade a issuer e audiência.

## Pré-requisitos

Liste seletor de pods, labels de namespaces, CNI, RoleBindings, ClusterRoleBindings e ServiceAccounts.

## Invariantes e fronteiras de confiança

Isolamento de entrada e saída depende de seleção e políticas aplicáveis. Nenhum binding amplo sem motivo e controle de quem pode alterar labels que definem fronteiras.

## Classes de falhas, evidências e falsos positivos

Label faltante, agregação de roles e política aditiva podem mudar o resultado. Egress negado pode se confundir com DNS indisponível.

## Avaliação autorizada e interpretação das evidências

Modele grafos de conexão e permissão com manifests fictícios. Compare peer permitido e negado, DNS previsto e verbos por namespace.

## Mitigação, impacto contextual e reteste

Use default deny com exceções mínimas, service accounts dedicadas, tokens projetados e controles de alteração. Reteste caminhos de serviço e atualização de labels. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

O efeito depende do CNI e da implementação. L7 e identidade de aplicação requerem controles adicionais.

## Referências primárias

- [Referência principal](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

## Documento relacionado

- [OCI, confinamento de Pods e políticas de admissão](oci-k8s.md)
