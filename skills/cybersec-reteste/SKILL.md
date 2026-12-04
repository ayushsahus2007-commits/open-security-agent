---
name: cybersec-reteste
description: "Verifica correções defensivas e qualidade de detecção em sistemas próprios. Use para regressão de segurança, avaliação de logs, confirmação de patches e encerramento de achados."
---

# Reteste defensiva

Trabalhe com repositórios próprios ou autorizados, código local, configurações exportadas e evidência saneada. Limite a atividade a revisão defensiva, correções e testes locais de propriedades esperadas com dados fictícios. Use as permissões normais do cliente.

## Fluxo

1. Recupere o achado, a versão original e a propriedade que a correção deve preservar. Determine a evidência de rollout ou de configuração efetiva.
2. Defina casos legítimos, negações esperadas e lacunas de cobertura com dados fictícios e código local. Rode os testes de segurança e regressão adequados à mudança.
3. Se usar telemetria, diferencie evento, ingestão, alerta e triagem. Preserve offset, versão, denominador e sinais concorrentes.
4. Registre estado corrigido, ainda aberto ou inconclusivo, acompanhando cada decisão com teste executado, resultado, limitações e risco residual.

## Resultado

Para cada achado, registre evidência e localização, versão, propriedade afetada, impacto contextual, proposta de correção e critério de reteste. Separe observado, inferido e desconhecido. Indique testes que foram executados e resultados. Preserve dados sensíveis fora da saída. Use IDs de requisitos somente com versão e fonte verificadas.

## Referências sob demanda

Leia somente os documentos pertinentes à tarefa.

- [Contrato de detecção para regras SIEM portáveis](references/deteccao-detection-contract.md)
- [Sigma, SIEM e qualidade de telemetria](references/deteccao-sigma-qualidade.md)
- [Cronologia de disco, memória e registros](references/forense-timeline.md)
- [Relatórios de risco residual, retestes e métricas de cobertura](references/gestao-evidencia-relatorio.md)
