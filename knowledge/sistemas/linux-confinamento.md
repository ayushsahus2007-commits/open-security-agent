---
id: "sistemas-linux-confinamento"
title: "Linux, serviços e composição de isolamento"
domain: "sistemas"
subdomain: "linux-confinamento"
source_id: "linux"
source_url: "https://docs.kernel.org/userspace-api/seccomp_filter.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["sistemas-windows-token"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "28498a63d2442d3d3cbbd81d647b863496910d9dc9b774b51021baadd732f588"
---
# Linux, serviços e composição de isolamento

## Resumo técnico e arquitetura

DAC controla proprietário e modo, capabilities dividem autoridade, namespaces delimitam visão, cgroups regulam recursos e seccomp restringe syscalls. LSM aplica política adicional.

## Pré-requisitos

Colete kernel, distro, supervisor, UID/GID, capabilities, namespaces, seccomp, LSM, mounts e logs.

## Invariantes e fronteiras de confiança

Defaults devem cair no privilégio mínimo efetivo. A proteção depende de montagem, descritores abertos, capabilities efetivas e contexto LSM. Logs de negação precisam de origem e timestamp.

## Classes de falhas, evidências e falsos positivos

Serviço configurado com restrições pode herdar contexto mais amplo. Timeout, LSM e erro de permissão DAC podem produzir sintomas semelhantes.

## Avaliação autorizada e interpretação das evidências

Estude unidade systemd e fixtures de eventos. Confirme UIDs efetivos, conjuntos de capabilities, mounts esperados, syscall de aplicação benigna e limites de cgroup.

## Mitigação, impacto contextual e reteste

Combine isolamento de filesystem, identidades dedicadas, seccomp, LSM e atualizações. Reteste boot limpo, recarga, rotação e caminhos de persistência de dados legítimos. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

A presença de seccomp confirma filtragem. A segurança depende do filtro efetivo e da fronteira do host.

## Referências primárias

- [Referência principal](https://docs.kernel.org/userspace-api/seccomp_filter.html)

## Documento relacionado

- [Windows, tokens de acesso e proteção de serviços](windows-token.md)
