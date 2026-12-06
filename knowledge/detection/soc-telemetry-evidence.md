---
id: "detection-soc-telemetry-evidence"
domain: "detection"
title: "Wazuh and Suricata SOC telemetry evidence"
source_url: "https://documentation.wazuh.com/current/user-manual/manager/alert-management.html"
language: "en"
cwe_ids: []
owasp_ids: ["A09:2025"]
asvs_chapters: []
attack_ids: []
review_status: "editorial"
sha256: "8ce0aa608b92d4cf677484b6148ccef3297eb8704081dc53ef41f8cbc867db5a"
---
# Wazuh and Suricata SOC telemetry evidence

## Control objective

Keep the original alert export in its privacy boundary. When handing an alert to an agent or reviewer, prefer the source, rule identifier, native severity, UTC timestamp, and source line. Record an exact-byte digest of the original export. A Wazuh rule level and a Suricata signature priority have different meanings. Preserve both in their original scales and rank incidents through separate, explicit analyst criteria.

## Verification

Compare a known positive alert with a negative fixture and a telemetry-unavailable fixture. Record the sensor, parser, rule revision, collection interval, and clock assumptions in the private evidence inventory. When a Wazuh alert wraps an upstream network alert, decide whether the two rows represent one observation or independent signals before counting them. A silent sensor and a clean baseline need different conclusions.

## Review boundaries

Separate a sensor alert from observed prevention, a confirmed incident, and any analyst-authorized response. A collector can suppress records due to filtering or threshold configuration. Record that boundary alongside timestamps. Keep payloads, hostnames, user identities, and internal addresses in the original artifact.

## References

- [Primary source](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html)
- [Suricata EVE JSON format](https://docs.suricata.io/en/suricata-8.0.0/output/eve/eve-json-output.html)
- [AiSOC decision ledger](https://github.com/beenuar/AiSOC)
