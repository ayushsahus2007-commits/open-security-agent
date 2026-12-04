---
id: "mobile-android"
title: "Android, IPC, sandbox e armazenamento"
domain: "mobile"
subdomain: "android"
source_id: "android"
source_url: "https://source.android.com/docs/security/app-sandbox"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["mobile-ios"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "33bbcbf48c845f8116c45ec3a3e25051e82762a46da3e31ef1e06362317f0697"
---
# Android, IPC, sandbox e armazenamento

## Resumo técnico e arquitetura

O UID do app e SELinux impõem sandbox. Intents, Binder e providers cruzam a fronteira. Keystore e armazenamento têm políticas distintas por dispositivo e usuário.

## Pré-requisitos

Identifique minSdk/targetSdk, merged manifest, assinatura, providers, WebViews e configuração de rede.

## Invariantes e fronteiras de confiança

Componentes exportados precisam de necessidade e autorização explícita. Identidade do chamador deve amarrar IPC a operações sensíveis. Keys seguem política de autenticação e backup.

## Classes de falhas, evidências e falsos positivos

Flavors mudam exported, debuggable e pinagem. Fixtures com app de teste assinado podem ter permissões diferentes da produção.

## Avaliação autorizada e interpretação das evidências

Revise APK próprio, merged manifest, atributos efetivos, logs simulados de IPC e regras de backup. Valide chamadas benignas de dois perfis fictícios em emulador.

## Mitigação, impacto contextual e reteste

Restrinja exportação, valide chamador e escopo de URIs, proteja dados locais e reteste cold start, restore e troca de perfil. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Garantia hardware-backed depende do dispositivo e da configuração. Build debug e release exigem avaliação independente.

## Referências primárias

- [Referência principal](https://source.android.com/docs/security/app-sandbox)

## Documento relacionado

- [iOS, entitlements, Keychain e transporte](ios.md)
