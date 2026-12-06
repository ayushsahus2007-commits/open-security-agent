---
id: "iot-ot-industrial-architecture"
domain: "iot-ot"
title: "OT segmentation: Purdue model, IEC 62443 zones and conduits, Modbus, OPC UA and safety"
source_url: "https://csrc.nist.gov/pubs/sp/800/82/r3/final"
source_version: "NIST SP 800-82 Rev. 3 (2023) / ISA/IEC 62443 series / CISA OT guidance / ATT&CK for ICS v19"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-306", "CWE-319", "CWE-284"]
owasp_ids: ["A01:2025", "A02:2025", "A06:2025", "A07:2025"]
asvs_chapters: ["V12", "V13"]
attack_ids: ["T0886", "T0822", "T0859", "T1692.001", "T0836"]
related_ids: ["iot-ot-wireless-firmware", "networking-dns-segmentation", "detection-ransomware-resilience-incident-response"]
---
# OT segmentation: Purdue model, IEC 62443 zones and conduits, Modbus, OPC UA and safety

## Control objective

In operational technology (OT) the priorities are human safety, then availability and integrity of the physical process, then confidentiality. Many field protocols, including Modbus/TCP, have no authentication: any host that can reach a controller can write its registers. Security therefore depends on architecture. A flat network, a dual-homed engineering workstation or a vendor remote-access path that skips the DMZ turns an IT compromise into process manipulation. Inventory controllers, HMIs, engineering workstations, historians, gateways, remote access paths and every flow that crosses a zone.

## Architecture and review signals

- No demilitarized zone between enterprise IT (Purdue levels 4 and 5) and site operations (level 3): direct routes or firewall rules from office networks to levels 0 to 2.
- Zones and conduits not documented as IEC 62443-3-2 requires: no zone list with target security levels (SL 1 to SL 4), or conduits that allow `any` service.
- Controllers, HMIs or protocol ports (502 Modbus, 102 S7, 44818 EtherNet/IP, 20000 DNP3, 4840 OPC UA) reachable from the internet or from the corporate VPN.
- Remote access that terminates inside the control network: vendor modems, always-on remote desktop tools, shared accounts, no multi-factor authentication.
- OPC UA endpoints offering `SecurityMode` `None`, anonymous user tokens.
- Safety instrumented system (SIS) controllers on the same network segment as the basic process control system, or engineering workstations that can program both.

## Defensive pattern

Partition the system into zones with common security requirements and connect them only through conduits with explicit allow rules, default deny, in both directions. Put an OT DMZ between IT and OT and terminate every cross-boundary session there through brokers such as historian replicas and jump hosts. Use unidirectional gateways where data only needs to leave. Require multi-factor authentication, per-user accounts and session recording for remote access. Enable OPC UA `SignAndEncrypt` with managed application certificates, and confine legacy protocols to a single zone. Keep SIS logically or physically separate.

Safety and security interact. Patching, active scanning or account lockout can stop a process or disable a safety function, and legacy controllers can fault when probed. Prefer passive monitoring from a SPAN port or tap, schedule changes with process engineers, and keep offline, tested backups of controller logic.

## Verification

Work from firewall rule exports and offline packet captures first, and confirm each allowed flow maps to a documented conduit. From a test host in the IT zone of a lab or staging environment, confirm ports 502, 102, 44818, 20000 and 4840 are unreachable. In a simulator, send a Modbus write from an unauthorized zone and expect a drop and an alert. Query a test OPC UA server's endpoints and confirm `None` is not offered. Do not actively scan production controllers without the asset owner's written approval and a maintenance window.

## Primary references

- [NIST SP 800-82 Rev. 3, Guide to Operational Technology (OT) Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [ISA/IEC 62443 Series of Standards](https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards)
- [CISA Primary Mitigations to Reduce Cyber Threats to Operational Technology](https://www.cisa.gov/resources-tools/resources/primary-mitigations-reduce-cyber-threats-operational-technology)
- [CISA Principles of Operational Technology Cyber Security](https://www.cisa.gov/resources-tools/resources/principles-operational-technology-cyber-security)
- [MITRE ATT&CK for ICS matrix](https://attack.mitre.org/matrices/ics/)
