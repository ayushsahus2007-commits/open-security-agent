---
id: "iot-ot-wireless-firmware"
title: "WPA3, 802.1X, Bluetooth, NFC e confiança no firmware"
domain: "iot-ot"
subdomain: "wireless-firmware"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/153/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["iot-ot-arquitetura-industrial"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "66355f67c668687284f3e8fcb86ee82e9efa6d331255c32c6ef70aa0ee037050"
---
# WPA3, 802.1X, Bluetooth, NFC e confiança no firmware

## Resumo técnico e arquitetura

802.1X liga supplicant, autenticador e serviço de autenticação. WPA3 depende do modo implantado. Bluetooth e NFC têm fronteiras próprias de proximidade e identidade. Firmware depende de raiz de confiança e rollback policy.

## Pré-requisitos

Inventarie SSIDs, EAP, CA de servidor, pairing, leitores NFC, versões de firmware e cadeia de atualização.

## Invariantes e fronteiras de confiança

EAP precisa validar identidade do servidor conforme implantação. Proximidade ou identificador de tag requer autenticação adicional para decisões sensíveis. Imagem atualizada precisa de verificação de autenticidade.

## Classes de falhas, evidências e falsos positivos

Modo de transição, roaming, cache e relógio afetam logs. Proximidade pode gerar falsos positivos de presença. Firmware assinado pode estar fora da política de versão.

## Avaliação autorizada e interpretação das evidências

Revise configuração e evidência sintética. Teste troca de certificado, perfil de dispositivo e rollback permitido por política em fixture ou simulador.

## Mitigação, impacto contextual e reteste

Desative modos legados após planejar migração, restrinja pairing e revalide assinatura e versão em atualização. Reteste provisionamento e recuperação. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

SP 800-153 antecede WPA3. Confirme requisitos atuais com documentação do fabricante e padrões relevantes.

## Referências primárias

- [Referência principal](https://csrc.nist.gov/pubs/sp/800/153/final)
- [Referência complementar](https://reference.opcfoundation.org/Core/Part2/v105/docs/)

## Documento relacionado

- [OT, Modbus, OPC UA e segmentação com segurança operacional](arquitetura-industrial.md)
