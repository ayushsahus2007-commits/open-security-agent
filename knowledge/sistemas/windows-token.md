---
id: "sistemas-windows-token"
title: "Windows, tokens de acesso e proteção de serviços"
domain: "sistemas"
subdomain: "windows-token"
source_id: "microsoft"
source_url: "https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["sistemas-linux-confinamento"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "9bfb22fd8834dbf2cd03a3ba82e959fab47f6db4dbfd458fdac5e754086e1c56"
---
# Windows, tokens de acesso e proteção de serviços

## Resumo técnico e arquitetura

Processos operam com tokens que carregam SIDs e privilégios. ACLs governam recursos. Integrity levels e isolamento baseado em virtualização adicionam fronteiras onde suportados.

## Pré-requisitos

Colete versão do Windows, serviços, contas, tipos de logon, ACLs, configuração de VBS e eventos.

## Invariantes e fronteiras de confiança

O caminho de execução de serviço e seus ativos precisam de ACL compatível com sua identidade. Auditoria deve distinguir alteração de configuração, login e criação de processo.

## Classes de falhas, evidências e falsos positivos

Herança de ACL, serviços legados e política não aplicada podem criar permissões efetivas inesperadas. Atualizações legítimas também alteram serviços.

## Avaliação autorizada e interpretação das evidências

Revise snapshot exportado de serviço, assinatura e árvore de processos fictícia. Compare configuração desejada e obtida após reboot autorizado em VM.

## Mitigação, impacto contextual e reteste

Use identidade dedicada, ACL restritiva, proteção aplicável por versão e audit policy alinhada. Reteste atualização assinada e negações esperadas de usuários comuns. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Estado de VBS depende de hardware, build e política. Correlacione eventos por host, boot e coleta.

## Referências primárias

- [Referência principal](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)

## Documento relacionado

- [Linux, serviços e composição de isolamento](linux-confinamento.md)
