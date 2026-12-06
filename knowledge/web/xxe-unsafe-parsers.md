---
id: "web-xxe-unsafe-parsers"
domain: "web"
title: "XML external entities (XXE) and unsafe document parsers"
source_url: "https://cwe.mitre.org/data/definitions/611.html"
source_version: "CWE 5.0 / OWASP ASVS 5.0 V5"
retrieved_at: "2026-12-04"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-611", "CWE-776", "CWE-400"]
owasp_ids: ["A02:2025"]
asvs_chapters: ["V1"]
attack_ids: ["T1190"]
related_ids: ["web-ssrf", "web-path-traversal-file-upload"]
---
# XML external entities (XXE) and unsafe document parsers

## Control objective

Document parsers that resolve external entities, DTDs, or remote resources allow local file disclosure, SSRF, and entity-expansion denial of service (Billion Laughs). Inventory every XML, SOAP, SAML, RSS/Atom, SVG, DOCX/XLSX/PPTX (OOXML), PDF, and CSV/spreadsheet import path in the application and its background workers.

## Architecture and review signals

- XML parsers instantiated with default settings that allow `DOCTYPE` declarations or external general/parameter entities (`DocumentBuilderFactory`, `SAXParser`, `lxml`, `libxml2`, `xml.etree`).
- Indirect XML parsing inside SAML assertions, Office document converters, SVG sanitizers/rasterizers, or headless-browser PDF generators.
- CSV exports that emit leading formula characters (`=`, `+`, `-`, `@`) without neutralizing them for spreadsheet clients, or recursive decompression without output-size caps.

## Defensive pattern

Disable DTD processing (`disallow-doctype-decl`) and external entity resolution on every XML parser, or use hardened wrappers such as `defusedxml` in Python. Prefer JSON over XML for new interfaces. Run complex media, SVG, and PDF conversions inside isolated, network-restricted worker sandboxes with strict memory, CPU, and output-size limits.

## Verification

Write unit tests feeding an XML fixture containing a `DOCTYPE` entity declaration and a nested entity expansion fixture to the parser. Assert that both are rejected immediately with zero filesystem reads and zero outbound network calls. Verify that SVG/OOXML conversion tests execute with network egress disabled.

## Primary references

- [MITRE CWE-611](https://cwe.mitre.org/data/definitions/611.html)
- [MITRE CWE-776](https://cwe.mitre.org/data/definitions/776.html)
- [OWASP XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
