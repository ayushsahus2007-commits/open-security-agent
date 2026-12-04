# Matriz de revisão

| Pergunta | Evidência esperada |
|---|---|
| Quem decide acesso ao recurso? | Identidade efetiva, política, caminho no código e operações dependentes |
| Onde há dependência que muda estado? | Fluxo de requisição, transação, fila e compensação |
| O que acontece se o consumidor recebe a mesma mensagem duas vezes? | Regra de idempotência, chave e fronteira transacional |
| A mudança mantém compatibilidade? | Callers atuais, formatos persistidos, rollout e retorno seguro |
| Quando é possível reverter? | Critério de pausa, etapa irreversível e verificação após rollback |
| Qual melhoria pode ser demonstrada? | Teste existente ou fixture local, versão e resultado observado |

Para um ADR, registre título, estado, data, requisito, alternativas,
decisão, consequências e condição que justificaria revisitar a escolha.
Use o vocabulário do domínio do projeto. Preserve divergências entre
documentação e runtime no registro até verificar a origem de cada uma.

## Exemplo sintético

Dois módulos usam identificadores de cliente distintos. A proposta precisa
definir um ponto de tradução, a autoridade sobre a tabela de vínculo e
como tratar uma mensagem atrasada após mudança de permissão. O teste de
aceitação cobre o mapeamento legítimo e a rejeição esperada quando falta
autoridade. A reversão preserva as mensagens já persistidas.
