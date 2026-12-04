---
name: cybersec-arquitetura
description: "Revise ou desenhe a arquitetura de sistemas próprios. Use para mapear fronteiras, responsabilidades, dependências, decisões de arquitetura, mudanças incrementais e critérios de aceitação."
---

# Revisão de arquitetura

1. Leia as instruções do projeto, a documentação de arquitetura, entradas do sistema, manifests e testes de integração existentes. Identifique o que foi observado e o que ainda é hipótese.
2. Mapeie atores, dados sensíveis, serviços, filas e armazenamentos. Em cada transição, anote quem controla a entrada, onde a autorização ocorre e quem sustenta a decisão em runtime.
3. Explicite requisitos e invariantes antes de sugerir mudanças. Por exemplo, a seleção de uma empresa no front-end deve corresponder ao escopo autorizado no servidor e na persistência.
4. Compare a arquitetura atual com a menor mudança viável. Registre limites, efeitos para callers, custo de migração, disponibilidade, telemetria e reversão.
5. Para uma decisão relevante, registre contexto, decisão, alternativas e consequências em ADR no formato do projeto. Esclareça ambiguidades que alterem escopo ou comportamento.
6. Prefira mudanças pequenas com critérios verificáveis. Use fixtures locais e testes existentes para confirmar comportamento legítimo, isolamento e compatibilidade. Vincule qualquer conclusão à versão ou ao diff observado.

Entregue mapa de dependências e fronteiras, decisões pendentes, sequência de mudanças e evidência de aceitação. Para detalhes, use [matriz de revisão e ADR](references/decisoes.md).
