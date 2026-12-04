---
name: cybersec-auditoria
description: "Planeja auditorias defensivas de repositórios e sistemas próprios. Use para delimitar escopo, mapear superfícies, avaliar evidências, priorizar achados e produzir relatórios de segurança."
---

# Auditoria defensiva

Trabalhe com repositórios próprios ou autorizados, código local, configurações exportadas e evidência saneada. Limite a atividade a revisão defensiva, correções e testes locais de propriedades esperadas com dados fictícios. Use as permissões normais do cliente.

## Fluxo

1. Identifique escopo, ambiente, revisão do código e comandos oficiais de teste do projeto. Use arquivos locais, manifests e documentação do sistema para estabelecer o inventário.
2. Mapeie fluxos de identidade e dados e escolha as fronteiras sensíveis. Compare autenticação, autorização, armazenamento, dependências e operações administrativas.
3. Revise cada achado a partir de arquivo e linha ou configuração observada. Registre premissas, controle existente, exposição, impacto local e evidência faltante.
4. Indique a menor correção suficiente e critérios de verificação. Priorize ações por aplicabilidade e contexto do ativo. Mantenha mudanças de código dentro do objetivo solicitado.

## Resultado

Para cada achado, registre evidência e localização, versão, propriedade afetada, impacto contextual, proposta de correção e critério de reteste. Separe observado, inferido e desconhecido. Indique testes que foram executados e resultados. Preserve dados sensíveis fora da saída. Use IDs de requisitos somente com versão e fonte verificadas.

## Referências sob demanda

Leia somente os documentos pertinentes à tarefa.

- [Relatórios de risco residual, retestes e métricas de cobertura](references/gestao-evidencia-relatorio.md)
- [Reconciliação de evidências na triagem de vulnerabilidades](references/gestao-vulnerability-triage.md)
- [Revisão de código e análise de causa raiz para correção](references/pesquisa-causa-raiz.md)

## Cobertura e revisão de evidências

Para auditorias com várias superfícies, use o [registro de cobertura](references/cobertura.md). Mantenha IDs estáveis, revisão do código e estados explícitos. Antes de concluir, releia o trecho citado em uma segunda passada e confira a propriedade, a hipótese alternativa e o controle existente. O validador local `scripts/validar_registro.py` verifica a consistência do JSON, sem emitir conclusões sobre o código.
