# MCP, autorização de ferramentas e agente defensivo

## Resumo técnico e arquitetura

Host conecta servidores e decide exposição de ferramenta. Servidor implementa autorização de recursos. Modelo propõe operações e recebe respostas com dados não confiáveis.

## Pré-requisitos

Registre cliente, transportes, ferramentas, credenciais, limites de acesso e escopos por operação.

## Invariantes e fronteiras de confiança

A ferramenta faz leitura por ID canônico e valida limites. No transporte local, identidade depende da fronteira do SO. Remoto exige modelo de credenciais e audience por recurso.

## Classes de falhas, evidências e falsos positivos

Description, resultado e dados contidos podem influenciar chamadas futuras. Servidor com acesso excessivo pode agir como intermediário confundido.

## Avaliação autorizada e interpretação das evidências

Teste discovery, schemas, argumentos inválidos, leitura negada e chat com resposta de ferramenta falsificada usando dados inofensivos.

## Mitigação, impacto contextual e reteste

Use menor privilégio, allowlist por ferramenta, logs sem conteúdo sensível e isolamento de processo. Reteste negações e orçamento. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Suporte MCP em um host não implica suporte no chat do fornecedor. Políticas de transporte e autorização precisam ser verificadas pela revisão publicada.

## Referências primárias

- [Referência principal](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

## Documento relacionado

- [RAG, poisoning, proveniência e isolamento de dados](ia-rag-injecao.md)

Origem no pacote CyberSec 2.0.2: `ia-mcp-agentes`. A fonte primária e versões aplicáveis constam no texto. SHA-256 do corpo de origem: `33786ba4c365e9db52ebd3283c83346550394a536c628a51bb02f68caaba04ba`.
