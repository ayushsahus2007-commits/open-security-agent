# OCI, confinamento de Pods e políticas de admissão

## Resumo técnico e arquitetura

Namespaces e cgroups isolam recursos, capabilities e seccomp reduzem autoridade, admission valida spec e o kubelet concretiza a execução.

## Pré-requisitos

Identifique runtime OCI, versão Kubernetes, CNI, admission, registries, imagens e runtimeClasses.

## Invariantes e fronteiras de confiança

Pod deve operar com UID adequado, privilégios mínimos, perfil definido e mounts limitados. Aplicar política exige considerar workload final e exceções por namespace.

## Classes de falhas, evidências e falsos positivos

Dry-run ou warn pode sinalizar sem bloquear. Admission mutante pode mudar a configuração final. Digest fixo confirma identidade do artefato.

## Avaliação autorizada e interpretação das evidências

Revise manifests renderizados e PodSpec admitido offline. Use fixtures com contexto restrito e com violação explícita de configuração para comparar decisão.

## Mitigação, impacto contextual e reteste

Aplique perfil apropriado com transição audit→enforce planejada, assine imagens, fixe digest e reteste atualização, init containers e ephemeral containers. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Um controle de spec não prova isolamento em execução. Camadas do host e runtime precisam de verificação independente.

## Referências primárias

- [Referência principal](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

## Documento relacionado

- [Kubernetes NetworkPolicy, RBAC e identidade de serviço](containers-network-rbac.md)

Origem no pacote CyberSec 2.0.2: `containers-oci-k8s`. A fonte primária e versões aplicáveis constam no texto. SHA-256 do corpo de origem: `533f79fd10c60073a41a03240233c34ddd6efbb968327c2bbf0059dc1633c98a`.
