---
id: "iot-ot-arquitetura-industrial"
title: "OT, Modbus, OPC UA e segmentação com segurança operacional"
domain: "iot-ot"
subdomain: "arquitetura-industrial"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/82/r3/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["iot-ot-wireless-firmware"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "4d2964fa375d6a53df059e38d116046f7dd89239e505c507b8f9d28dfed3d266"
---
# OT, Modbus, OPC UA e segmentação com segurança operacional

## Resumo técnico e arquitetura

A rede industrial conecta controle físico com supervisão e manutenção. Modbus legado pode depender da segmentação. OPC UA pode usar identidades de aplicação e canal seguro.

## Pré-requisitos

Mapeie zonas, conduítes, PLCs, HMIs, engenharia, gateways, segurança funcional e responsáveis por processo.

## Invariantes e fronteiras de confiança

Mudanças têm requisitos de disponibilidade, segurança física e fallback. Caminho administrativo precisa ser identificável e separado de fluxos cíclicos. Confiança OPC UA depende de certificados e modos configurados.

## Classes de falhas, evidências e falsos positivos

Picos por manutenção, queda de sensores e restauração de redundância podem parecer incidente. Conectividade silenciosa de equipamentos legados limita inferência.

## Avaliação autorizada e interpretação das evidências

Revise diagrama e captures offline saneadas. Use simulador próprio de processo com fluxo somente sintético e compare zonas, eventos e falha segura.

## Mitigação, impacto contextual e reteste

Imponha conduítes mínimos, gestão de acesso remoto e chave/certificado de aplicação quando aplicável. Reteste operação e fallback com engenharia responsável. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Equipamentos legados variam por versão. NIST SP 800-82r3 é versão final consultada, revisão seguinte apareceu como draft na fonte.

## Referências primárias

- [Referência principal](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [Referência complementar](https://reference.opcfoundation.org/Core/Part2/v105/docs/)

## Documento relacionado

- [WPA3, 802.1X, Bluetooth, NFC e confiança no firmware](wireless-firmware.md)
