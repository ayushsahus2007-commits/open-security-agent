---
id: "iot-ot-wireless-firmware"
title: "WPA3, 802.1X, Bluetooth, NFC and firmware confidence"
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
related_ids: ["iot-ot-industrial-architecture"]
cwe_ids: ["CWE-295", "CWE-494"]
attack_ids: []
language: "en"
sha256: "b14ef60b8e3b019b28a6c9b7f4fd98bd498de361133606e05e3e0eac7584d634"
---
# WPA3, 802.1X, Bluetooth, NFC and firmware confidence

## Technical overview and architecture

802.1X combines a supplicant, authenticator and authentication service. WPA3 depends on the implemented mode. Bluetooth and NFC have their own proximity and identity boundaries. Firmware depends on trust root and rollback policy.

## Prerequisites

Inventory SSIDs, EAP, CA server, pairing, NFC readers, firmware versions and update chain.

## Invariants and trust boundaries

EAP needs to validate server identity according to deployment. Proximity or tag identifier requires additional authentication for sensitive decisions. Updated image needs authenticity verification.

## Failure classes, evidence, and false positives

Transition mode, roaming, cache and clock affect logs. Proximity can generate false positives of presence. Signed Firmware may be out of version policy.

## Authorized assessment and evidence interpretation

Review setup and synthetic evidence. Test certificate exchange, device profile and rollback allowed by fixture or simulator policy.

## Mitigation, contextual impact, and retesting

Disable legacy modes after planning migration, restrict pairing and revalidate signature and updated version. Retest provisioning and recovery. Evaluate the impact by the asset, effective authority and observable condition described in the analysis.

## Limitations and open questions

SP 800-153 precedes WPA3. Confirm current requirements with manufacturer documentation and relevant standards.

## Primary references

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/153/final)
- [Additional reference](https://reference.opcfoundation.org/Core/Part2/v105/docs/)

## Related article

- [OT, Modbus, OPC UA and segmentation for operational safety](industrial-architecture.md)
