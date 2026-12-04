---
id: "redes-tls-quic"
title: "TLS 1.3, QUIC e confiança em proxies"
domain: "redes"
subdomain: "tls-quic"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc8446.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["redes-dns-segmentacao"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "2c41288062e91de69089f1e1537063580ace25925afae284769993b8db724244"
---
# TLS 1.3, QUIC e confiança em proxies

## Resumo técnico e arquitetura

TLS autentica endpoints e deriva chaves por sessão. QUIC integra o handshake TLS e protege transporte sobre UDP. O certificado do edge identifica uma fronteira distinta do trecho edge→origin.

## Pré-requisitos

Inventarie listeners TCP/UDP, versões, TLS tickets, certificados e hops que terminam TLS. Separe captura passiva, métricas do edge e eventos do serviço.

## Invariantes e fronteiras de confiança

ALPN deve ser compatível em cada hop. 0-RTT depende de política anti-replay e de semântica segura. mTLS precisa validar cadeia, nome e finalidade de chave no ponto que autoriza.

## Classes de falhas, evidências e falsos positivos

Sessão retomada, fallback para TCP, interceptação corporativa e perda de pacotes podem produzir traces diferentes. Ausência de handshake completo na captura pode ser resumption. NAT pode mudar a tupla sem trocar a conexão QUIC.

## Avaliação autorizada e interpretação das evidências

Correlacione negotiation, ALPN, session resumption e request ID nos dois hops. Em ambiente próprio, use uma transação de leitura idempotente e verifique o caminho escolhido sem modificar o serviço.

## Mitigação, impacto contextual e reteste

Desabilite early data para operações com efeito, proteja o canal até a origem e monitore idade de certificados. Reteste conexões novas e retomadas e confirme a configuração observada de cada lado. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

UDP/443 filtrado pode parecer regressão de TLS. Criptografia do transporte limita o que uma captura revela. Consulte também RFC 9000 e RFC 9001.

## Referências primárias

- [Referência principal](https://www.rfc-editor.org/rfc/rfc8446.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc9000.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc8200.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc4271.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc8415.html)

## Documento relacionado

- [DNSSEC, IPv6 e segmentação em redes roteadas](dns-segmentacao.md)
