---
name: cybersec-infra
description: "Revisa infraestrutura própria, redes, IAM, Kubernetes e sistemas. Use para hardening e leitura de configurações exportadas ou infraestrutura como código."
---

# Infra defensiva

Trabalhe com repositórios próprios ou autorizados, código local, configurações exportadas e evidência saneada. Limite a atividade a revisão defensiva, correções e testes locais de propriedades esperadas com dados fictícios. Use as permissões normais do cliente.

## Fluxo

1. Inventarie ambientes, identidade efetiva, versões, endpoints, segmentos e políticas. Use IaC, manifests renderizados e logs exportados com dados minimizados.
2. Compare intenção e aplicação. Em cloud, avalie políticas organizacionais, sessão, identidade, recurso e chave. Em Kubernetes, verifique RBAC, política de admissão, CNI e isolamento do workload.
3. Separe alcance de rede, autenticação do protocolo e autorização do recurso. Correlacione comportamento com a versão, a origem da evidência e a janela da coleta.
4. Sugira a correção declarativa e a ordem de aplicação, com critérios de aceitação e reversão. Use comparações offline ou ambientes próprios com fixtures para confirmar o contrato.

## Resultado

Para cada achado, registre evidência e localização, versão, propriedade afetada, impacto contextual, proposta de correção e critério de reteste. Separe observado, inferido e desconhecido. Indique testes que foram executados e resultados. Preserve dados sensíveis fora da saída. Use IDs de requisitos somente com versão e fonte verificadas.

## Referências sob demanda

Leia somente os documentos pertinentes à tarefa.

- [Reconstrução de uma decisão de IAM em nuvem](references/cloud-identity-decision.md)
- [Armazenamento, KMS, rede privada e tenant em nuvem](references/cloud-chaves-dados.md)
- [Kubernetes NetworkPolicy, RBAC e identidade de serviço](references/containers-network-rbac.md)
- [OCI, confinamento de Pods e políticas de admissão](references/containers-oci-k8s.md)
- [DNSSEC, IPv6 e segmentação em redes roteadas](references/redes-dns-segmentacao.md)
- [TLS 1.3, QUIC e confiança em proxies](references/redes-tls-quic.md)
- [Oracle Net e TNS Listener: inventário, correção e evidências](references/redes-oracle-listener.md)
- [Linux, serviços e composição de isolamento](references/sistemas-linux-confinamento.md)
