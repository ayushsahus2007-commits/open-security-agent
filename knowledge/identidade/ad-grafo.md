---
id: "identidade-ad-grafo"
title: "Active Directory, Kerberos e grafo efetivo de privilégios"
domain: "identidade"
subdomain: "ad-grafo"
source_id: "microsoft"
source_url: "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["identidade-adcs-federacao"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "f1c8f65c1f55c6cc07024c99cadfee4c61b6cd51496a98fe793759ea7e712b88"
---
# Active Directory, Kerberos e grafo efetivo de privilégios

## Resumo técnico e arquitetura

Um KDC emite tickets, LDAP publica atributos do diretório e ACLs governam operações. GPO depende de link, ordem e escopo. Relações de confiança mudam as origens de identidades aceitas.

## Pré-requisitos

Obtenha exportação autorizada de grupos, delegações, GPOs, SPNs, ACEs, trusts, limites de replicação e política LDAP.

## Invariantes e fronteiras de confiança

Acesso administrativo efetivo deve considerar nesting, herança, propriedade, escopo de GPO, SID filtering e contas de serviço. Mudança de grupo precisa de revisão e trilha.

## Classes de falhas, evidências e falsos positivos

Privilégios indiretos podem resultar de permissão de alteração. Falhas de relógio, DNS ou replicação podem parecer rejeição de identidade. Aceitação de ticket é distinta de autorização de objeto.

## Avaliação autorizada e interpretação das evidências

Revise grafo estático e compare ACE exportada, herança, token esperado e logs normalizados. Use nomes e SIDs fictícios na validação de caminhos de autorização.

## Mitigação, impacto contextual e reteste

Reduza delegações e privilégios de service accounts. Proteja estações administrativas, revise trusts e use trilha de alteração. Reteste com grupos atualizados e replicação concluída. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Sem snapshot temporal e cobertura dos controladores, o grafo representa estimativa. Efeito de GPO exige observar política aplicada.

## Referências primárias

- [Referência principal](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory)

## Documento relacionado

- [AD CS, federação, MFA e governança de certificados](adcs-federacao.md)
