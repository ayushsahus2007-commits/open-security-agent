---
id: "iot-ot-industrial-architecture"
title: "OT, Modbus, OPC UA and segmentation for operational safety"
domain: "iot-ot"
subdomain: "industrial-architecture"
source_id: "nist"
source_url: "https://csrc.nist.gov/pubs/sp/800/82/r3/final"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["iot-ot-wireless-firmware"]
cwe_ids: ["CWE-306", "CWE-319"]
attack_ids: []
language: "en"
sha256: "e3186afd6db6ea32ad38fc80ad19488d2ef62e336f59531baeb06c1263b059bb"
---
# OT, Modbus, OPC UA and segmentation for operational safety

## Technical overview and architecture

The industrial network connects physical control with supervision and maintenance. Legacy Modbus can depend on segmentation. OPC UA can use application identities and secure channel.

## Prerequisites

Map zones, conduits, PLCs, HMIs, engineering, gateways, functional safety and process responsible.

## Invariants and trust boundaries

Changes have availability requirements, physical security and fallback. Administrative path needs to be identifiable and separate from cyclical flows. OPC UA trust depends on certificates and configured modes.

## Failure classes, evidence, and false positives

Maintenance spikes, sensor drop and redundancy restoration may seem incidental. Silent connectivity of legacy equipment limits inference.

## Authorized assessment and evidence interpretation

Review diagram and offline cleaned captures. Use your own process simulator with synthetic only flow and compare zones, events and safe failure.

## Mitigation, contextual impact, and retesting

Impose minimal conduits, remote access management and application key/certificate when applicable. Retest operation and fallback with responsible engineering. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

Legacy equipment varies by version. NIST SP 800-82r3 is final version consulted, next revision appeared as draft at source.

## Primary references

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [Additional reference](https://reference.opcfoundation.org/Core/Part2/v105/docs/)

## Related article

- [WPA3, 802.1X, Bluetooth, NFC and firmware confidence](wireless-firmware.md)
