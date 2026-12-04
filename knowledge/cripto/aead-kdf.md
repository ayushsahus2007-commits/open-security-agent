---
id: "cripto-aead-kdf"
title: "AEAD, nonces, KDF e integridade de mensagens"
domain: "cripto"
subdomain: "aead-kdf"
source_id: "ietf"
source_url: "https://www.rfc-editor.org/rfc/rfc5116.html"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cripto-pki-rotacao"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "3ea157ba5261e67e2ea2e05722e6e9832a792ce987b1d14511f5cc7c1be39703"
---
# AEAD, nonces, KDF e integridade de mensagens

## Resumo técnico e arquitetura

AEAD autentica ciphertext e AAD. Hash sem segredo oferece propriedade distinta de MAC e assinatura. HKDF separa extração e expansão. KDF de senha exige custo compatível.

## Pré-requisitos

Identifique algoritmo, envelope, serialização, origem da entropia, alocador de nonce, AAD, KDF e limites de volume.

## Invariantes e fronteiras de confiança

Unicidade de nonce por chave quando exigida deve sobreviver a restart e concorrência. AAD liga versão e contexto da mensagem. Verifique autenticação antes de disponibilizar plaintext.

## Classes de falhas, evidências e falsos positivos

Retries, snapshots e counters reiniciados podem repetir nonce. Serialização ambígua quebra interoperabilidade. Erro de tag pode indicar chave, AAD ou corrupção.

## Avaliação autorizada e interpretação das evidências

Valide integridade com vetores de referência e fixtures independentes de restart e rotação. Teste rejeição de modificações e erro interno tipado sem expor conteúdo.

## Mitigação, impacto contextual e reteste

Use primitivas revisadas e formatos versionados, separe chaves por finalidade e contabilize volume. Reteste concorrência, falha e recuperação. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

A política de nonce varia por algoritmo. Hashes e chaves têm ciclos de vida próprios. Consulte RFC 5869 para HKDF.

## Referências primárias

- [Referência principal](https://www.rfc-editor.org/rfc/rfc5116.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc5869.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc5280.html)

## Documento relacionado

- [PKI, assinatura e ciclo de vida de chaves](pki-rotacao.md)
