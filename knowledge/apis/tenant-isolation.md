---
id: "apis-tenant-isolation"
title: "Isolamento multi-tenant sob concorrência, filas e pooling"
domain: "apis"
subdomain: "tenant-isolation"
source_id: "owasp-api"
source_url: "https://owasp.org/API-Security/"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.339185+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["apis-isolamento-tenant"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "95f708da9b0774db0fb17e2e5922bc14d8cee1037b7a5af0b9202b48224493d0"
---
# Isolamento multi-tenant sob concorrência, filas e pooling

## Resumo técnico e arquitetura

Gateway, API, workers e banco observam identidades em momentos diferentes. Uma requisição autorizada às 10h não prova que um job seja autorizado às 11h. Modele as arestas como tuplas (ator, autoridade, tenant, objeto, ação, instante). Distinguir execução delegada pelo usuário de uma tarefa institucional muda a regra de reautorização. A segunda precisa de um principal de serviço e política explícita.

## Pré-requisitos e fronteiras

Reúna rotas, resolvers, jobs, nomes de cache e ciclo da conexão. Para cada aresta, identifique quem cria, quem valida e quem consome o identificador de tenant. O tenant do corpo pode selecionar contexto previamente autorizado. O armazenamento deve continuar aplicando escopo na consulta e nas relações. RLS pode oferecer proteção adicional quando sua implantação não permite bypass acidental.

## Invariantes e falhas de projeto

| Fronteira | Invariante | Evidência útil |
|---|---|---|
| API → SQL | Cada objeto e relação pertencem ao escopo autorizado | Consulta, role ativa e predicate efetivo |
| Transação → pool | Contexto vinculado à transação é descartado ao encerrá-la | Trace de acquisição/retorno da conexão e resultado em dois escopos |
| API → fila | Mensagem vincula tipo, autoridade e referências | DTO, versão, produção e decisão no consumo |
| Worker → storage | Artefato e link têm tenant, identidade e expiração definidos | Tipo de URL, política e metadata do artefato |
| API → cache | Identidade de visibilidade integra a chave e invalidação | Chave sem dados pessoais, TTL e motivo do cache hit |

A presença de tenant no campo JWT não comprova vinculação a objetos. Um worker que aceita a afirmação feita pela aplicação deve distingui-la de dados editáveis no payload. Um cache de autorização baseado só no ID do objeto assume um ID global e política estável, duas propriedades que precisam de comprovação.

## Evidência, avaliação segura e falsos positivos

Crie dois tenants próprios com recurso de mesmo identificador local e um usuário em cada. A matriz varia tenant, papel, ação, versão e estado do objeto. Inclua uma autorização revogada entre enfileiramento e execução. Compare a decisão esperada, trace local, contagem de linhas e presença do artefato. Com um pool de uma conexão, rode fixtures sequenciais separadas por commit e rollback. Teste primeiro o principal autorizado, depois o outro tenant e depois uma execução sem contexto. Uma resposta 404 pode representar ocultação legítima, recurso inexistente ou falha de escopo. Compare com os registros da decisão e com o estado do artefato.

## Mitigação, impacto contextual e reteste

A política de autorização deve ser acionada em cada consumidor protegido. Propague contexto autenticado ou referenciado pelo servidor, limite a duração, particione chaves e prefira constraints incorporando tenant nas relações. Em PostgreSQL, confirme a política RLS vigente e o papel efetivo. Avalie owner, `BYPASSRLS`, uso de `FORCE ROW LEVEL SECURITY` e ciclo transacional antes de atribuir cobertura. Para transações assíncronas, defina se o executor revalida acesso do usuário ou opera sob uma política de serviço independente. Reteste leitura, alteração, exportação, revogação e inexistência. O critério de aceitação exige nenhuma leitura, alteração ou artefato entre fronteiras e o caso autorizado ainda funcional.

## Limitações

Fixtures confirmam contratos observados. Replicação, reprocessamento e restauração de backup têm caminhos próprios. Sem observação do consumo de fila, a cobertura termina no pedido.

## Referências primárias

- [OWASP API Security](https://owasp.org/API-Security/)
- [PostgreSQL Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
- [Autorização por objeto](isolamento-tenant.md)
