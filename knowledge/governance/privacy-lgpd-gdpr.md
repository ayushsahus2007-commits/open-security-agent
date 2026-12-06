---
id: "governance-privacy-lgpd-gdpr"
domain: "governance"
title: "Privacy engineering for LGPD and GDPR"
source_url: "https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm"
source_version: "Lei 13.709/2018 (LGPD) / Resolução CD/ANPD 15/2024 and 19/2024 / Regulation (EU) 2016/679 (GDPR) / ASVS 5.0 V14"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-359", "CWE-532", "CWE-212"]
owasp_ids: ["A06:2025", "A09:2025"]
asvs_chapters: ["V14", "V16"]
attack_ids: []
related_ids: ["data-pii-logging-error-handling", "data-export-lifecycle", "governance-evidence-reporting", "detection-ransomware-resilience-incident-response"]
---
# Privacy engineering for LGPD and GDPR

## Control objective

Brazil's LGPD (Lei 13.709/2018) and the EU GDPR (Regulation 2016/679) turn privacy into engineering requirements with deadlines. Inventory every store of personal data, including logs, caches, backups, warehouses and processors, with purpose, legal basis, retention period and owner per field.

## Architecture and review signals

- Tables and event schemas with no recorded purpose or legal basis per field (LGPD Art. 6 and 7; GDPR Art. 5 and 6).
- No single subject identifier that links a person across services, so access, deletion and portability requests (LGPD Art. 18; GDPR Art. 15, 17 and 20) are answered by hand.
- Soft delete only, with copies left in indexes, exports, warehouses and backups.
- No retention job. LGPD Art. 15 and 16 require elimination when processing ends, apart from listed exceptions.
- Names, e-mail addresses, CPF or other national identifiers, tokens and free-text fields written to application logs, traces and error trackers.
- Transfers to processors or regions abroad with no recorded mechanism (LGPD Art. 33; GDPR Chapter V).

## Defensive pattern

Keep a data map as code: each field annotated with purpose, legal basis, retention and sensitivity, checked in CI when schemas change. Collect only the fields the purpose needs, pseudonymize identifiers in analytics, and log stable internal IDs instead of personal data. Build subject rights as tested features: a machine-readable export, deletion that fans out to every store and processor, correction and consent withdrawal. LGPD Art. 19 requires the complete access statement within 15 days, and GDPR Art. 12(3) allows one month.

For incidents, ANPD Resolução CD/ANPD 15/2024 requires the controller to notify ANPD and the data subjects within three business days when the incident may cause relevant risk or damage, allows supplementary information within twenty business days, and requires an incident register kept for at least five years. GDPR Art. 33 requires notice to the supervisory authority within 72 hours of becoming aware, unless risk is unlikely. Art. 34 adds notice to data subjects when the risk is high. Run a DPIA under GDPR Art. 35 before processing likely to cause high risk. Under LGPD Art. 38, ANPD may demand the equivalent report, the RIPD, and recommends one for high-risk processing. For international transfers use an adequacy decision or standard contractual clauses: ANPD Resolução 19/2024 in Brazil, the Commission's clauses in the EU.

## Verification

Create a synthetic data subject in a test environment, exercise every feature, then run the access export and the deletion flow and search every store, index, cache and log for the subject's identifiers; nothing may remain outside the documented backup window. Scan a sample of production-like logs for e-mail and CPF patterns and expect zero matches. Run an incident drill with a clock: from detection, produce the affected-record list and a draft notification within three business days and within 72 hours.

## Primary references

- [Lei 13.709/2018, Lei Geral de Proteção de Dados Pessoais (Planalto)](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
- [ANPD, Comunicação de Incidente de Segurança](https://www.gov.br/anpd/pt-br/canais_atendimento/agente-de-tratamento/comunicado-de-incidente-de-seguranca-cis)
- [ANPD approves the Regulamento de Comunicação de Incidente de Segurança](https://www.gov.br/anpd/pt-br/assuntos/noticias/anpd-aprova-o-regulamento-de-comunicacao-de-incidente-de-seguranca)
- [ANPD, Relatório de Impacto à Proteção de Dados Pessoais (RIPD)](https://www.gov.br/anpd/pt-br/canais_atendimento/agente-de-tratamento/relatorio-de-impacto-a-protecao-de-dados-pessoais-ripd)
- [ANPD, Transferência Internacional de Dados](https://www.gov.br/anpd/pt-br/assuntos/assuntos-internacionais/transferencia-internacional-de-dados)
- [Regulation (EU) 2016/679, General Data Protection Regulation (EUR-Lex)](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
- [European Commission, Standard Contractual Clauses](https://commission.europa.eu/law/law-topic/data-protection/international-dimension-data-protection/standard-contractual-clauses-scc_en)
- [MITRE CWE-359, Exposure of Private Personal Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/359.html)
