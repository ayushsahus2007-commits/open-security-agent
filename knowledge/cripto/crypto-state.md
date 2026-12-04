---
id: "cripto-crypto-state"
title: "Contrato de estado para AEAD e rotação"
domain: "cripto"
subdomain: "crypto-state"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:19:44.341891+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["cripto-aead-kdf"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "e122bd1dd86034a853a61a242c6baedb564557e569be8da525aded74fc48b91b"
---
# Contrato de estado para AEAD e rotação

## Resumo técnico e arquitetura

Defina um envelope versionado com tipo, identificador de chave, versão, nonce e ciphertext autenticado. O formato publicado define a serialização, e a validação deve evitar interpretações múltiplas. AAD vincula contexto, por exemplo classe de registro, versão do envelope e tenant quando esses valores definem quem pode ler. A camada de autorização escolhe o tenant. AAD preserva o vínculo criptográfico na hora da leitura.

## Pré-requisitos

Conheça algoritmo, biblioteca, key provider, orçamento de mensagens por chave, concorrência, estratégia de backup e prazo de leitura de dados históricos. Registre qual combinação de chaves e versão está habilitada para escrever e quais ainda podem ler.

## Invariantes e fronteiras

- `key_id` aponta para uma chave previamente autorizada. O formato não concede autoridade para baixar novas chaves.
- Para algoritmos que exigem nonces únicos, a propriedade é por chave. Persistência do contador, restauração e múltiplos escritores fazem parte do contrato.
- Leituras identificam versão e key ID antes de autenticar. Plaintext só é liberado após sucesso de autenticação.
- Rotação reduz escopo de escrita, preserva leitura planejada e permite desativação documentada. Log de uso de chave evita capturar plaintext ou material secreto.

## Classes de falha e falsos positivos

Uma restauração pode reintroduzir estado antigo do alocador, embora a chave tenha permanecido atual. Outra causa de tag inválida é diferenças de AAD ou de bytes canonizados entre versões. Chave selecionada incorretamente e truncamento de arquivo podem produzir o mesmo sinal. A ausência de falhas em uma janela normal não demonstra comportamento durante recuperação.

## Avaliação segura

Elabore uma tabela de cenários com chaves sintéticas. Para cada um, registre software, versão do formato, writer, `key_id` e transição, sem material secreto.

| Situação | Propriedade observável |
|---|---|
| Leitura na versão atual | Identidade e autenticidade verificadas antes do retorno |
| Ciphertext ou AAD sintético modificado | Erro controlado e nenhum plaintext |
| Escrita concorrente | Alocação mantém a propriedade exigida pelo algoritmo |
| Restart ou restore | Alocador segue o novo estado ou a chave muda de modo planejado |
| Envelope antigo em release nova | Leitura segue matriz de compatibilidade prevista |

## Mitigação e reteste

Use bibliotecas e gerência de chaves maduras. Escolha a construção conforme a propriedade de nonce que o sistema consegue assegurar. Desative escrita antiga, migre os dados e revogue leitura somente após validar retenção, contingência e recuperação. Critério de aceitação inclui rastreabilidade de versões, validação negativa genérica e possibilidade de rollback que não reintroduz reutilização de estado.

## Limitações

Resultados de vetores padronizados cobrem interoperabilidade de algoritmo, e propriedades em produção dependem da fonte de aleatoriedade, topologia e restauração. Conserve a justificativa de limites quantitativos conforme construção e parâmetros.

## Referências primárias

- [RFC 5116](https://www.rfc-editor.org/rfc/rfc5116.html)
- [NIST SP 800-57](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [AEAD e KDF](aead-kdf.md)
