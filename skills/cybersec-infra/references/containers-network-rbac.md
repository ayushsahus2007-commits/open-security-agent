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

- [OCI, confinamento de Pods e políticas de admissão](containers-oci-k8s.md)

Origem no pacote CyberSec 2.0.2: `containers-network-rbac`. A fonte primária e versões aplicáveis constam no texto. SHA-256 do corpo de origem: `e2529755c57cbd1e697bfb45a91e5e54b81fdc607d3c435640e1ba58e5fa0d3c`.
