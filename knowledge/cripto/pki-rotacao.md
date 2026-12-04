---
id: "cripto-pki-rotacao"
title: "PKI, assinatura e ciclo de vida de chaves"
domain: "cripto"
subdomain: "pki-rotacao"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cripto-aead-kdf"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "4f10f94ea09e1ebdd217239b069f9ae0b82f8fe103d351eef1b3b199350c60eb"
---
# PKI, assinatura e ciclo de vida de chaves

## Resumo técnico e arquitetura

Trust anchors, validação de caminho, política de nome, uso da chave e revogação determinam confiança. Assinatura liga dados a uma chave autenticada para um propósito.

## Pré-requisitos

Catalogue roots, intermediárias, chave por uso, ownership, validade, armazenamento, restore e trilha de acesso.

## Invariantes e fronteiras de confiança

A chave privada tem acesso limitado e trilha. Validação exige uso, identidade e tempo esperados. Rotação deve coordenar assinatura, verificação e distribuição.

## Classes de falhas, evidências e falsos positivos

Clock skew, intermediária errada, revogação indisponível e cache podem aparecer como a mesma falha. Retenção da chave de decriptação exige política própria.

## Avaliação autorizada e interpretação das evidências

Monte certificados sintéticos para uso, identidade e validade diferentes. Registre a regra de validação efetiva e teste a janela de rotação.

## Mitigação, impacto contextual e reteste

Defina assinatura com chaves separadas, rotação com sobreposição controlada, quarantine por comprometimento e recuperação testada. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

O consumidor pode aplicar política de revogação diferente por plataforma. Use RFC 5280 para formato e validação de caminho.

## Referências primárias

- [Referência principal](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc5869.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc5280.html)

## Documento relacionado

- [AEAD, nonces, KDF e integridade de mensagens](aead-kdf.md)
